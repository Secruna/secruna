// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package typst

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed main.typ sections/*.typ
var templates embed.FS

// Files returns the embedded template files, main.typ at the root.
func Files() fs.FS { return templates }

const install = "Install Typst 0.14 or 0.15 from https://github.com/typst/typst/releases " +
	"(or with a package manager, for example brew install typst) and put typst on PATH. " +
	"Only secruna report --format pdf needs Typst; Markdown, JSON and SARIF do not"

// Errors of the Typst subprocess. Their texts are fixed; none carries output of Typst.
var (
	ErrNotFound = errors.New("typst was not found on PATH. " + install)
	ErrVersion  = errors.New("the typst on PATH is not a supported version. " + install)
	ErrNoFonts  = errors.New("typst lists no embedded font with --ignore-system-fonts, " +
		"so it cannot render the report without system fonts. " + install)
	ErrRun = errors.New("typst did not finish successfully")
)

const maxOutput = 64 << 10 // bytes of standard output kept from one run

// Exec runs bin with args in dir and exactly env, without a shell, stdout to stdout, until ctx ends. The
// report command supplies it: no package below internal/scan starts a process (FR-1.20, SEC-13).
type Exec func(ctx context.Context, bin, dir string, env, args []string, stdout io.Writer) error

// Runner runs the Typst CLI through Exec (nil refuses), with PATH, HOME and SOURCE_DATE_EPOCH only.
type Runner struct {
	Getenv  func(string) string // nil reads PATH and HOME of the process
	Timeout time.Duration
	Exec    Exec
}

// Locate finds typst in the first absolute PATH entry and requires a supported version and a bundled font.
func (r Runner) Locate(ctx context.Context) (string, error) {
	bin := lookPath(r.getenv("PATH"))
	if bin == "" {
		return "", ErrNotFound
	}

	// From 0.14.0 (PDF/UA-1) to below 0.16.0; compiled here, not at initialisation (guard-runtime §2.1).
	versionLine := regexp.MustCompile(`^typst 0\.1[45]\.[0-9]+(?:[-+ ]|$)`)
	if out, err := r.run(ctx, bin, filepath.Dir(bin), "0", "--version"); err != nil || !versionLine.MatchString(strings.TrimSpace(out)) {
		return "", ErrVersion
	}

	fonts, err := r.run(ctx, bin, filepath.Dir(bin), "0", "fonts", "--ignore-system-fonts")
	if err != nil || strings.TrimSpace(fonts) == "" {
		return "", ErrNoFonts
	}

	return bin, nil
}

// Compile renders dir/main.typ with dir/data.json into out, an absolute path, with the command of
// scan-engine §6.5 step 4: bundled fonts only, no package path, the timestamp epoch, PDF/UA-1.
func (r Runner) Compile(ctx context.Context, bin, dir, out string, epoch int64) error {
	t := strconv.FormatInt(epoch, 10)
	noPackages := filepath.Join(dir, "no-packages")

	_, err := r.run(ctx, bin, dir, t, "compile", "--root", dir, "--input", "data=data.json",
		"--ignore-system-fonts", "--package-path", noPackages, "--package-cache-path", noPackages,
		"--creation-timestamp", t, "--pdf-standard", "ua-1", filepath.Join(dir, "main.typ"), out)

	return err
}

func (r Runner) run(ctx context.Context, bin, dir, epoch string, args ...string) (string, error) {
	if r.Exec == nil {
		return "", ErrRun
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	env := []string{"PATH=" + r.getenv("PATH"), "HOME=" + r.getenv("HOME"), "SOURCE_DATE_EPOCH=" + epoch}
	out := &capped{} // the program never blocks on a full pipe

	if err := r.Exec(ctx, bin, dir, env, args, out); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: stopped after %v", ErrRun, r.Timeout)
		}

		return "", ErrRun // the error names the program path; Typst's own output may quote the input
	}

	return string(out.buf), nil
}

func (r Runner) getenv(name string) string {
	if r.Getenv != nil {
		return r.Getenv(name)
	}

	return os.Getenv(name) //nolint:forbidigo // called for PATH and HOME only, the variables the Typst child gets
}

// lookPath returns the first absolute PATH entry that holds an executable typst, or "".
// Relative entries are skipped, so that the current directory never supplies the program.
func lookPath(path string) string {
	name := "typst"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}

		cand := filepath.Join(dir, name)
		if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() &&
			(runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0) {
			return cand
		}
	}

	return ""
}

// capped keeps the first maxOutput bytes and discards the rest; the program never blocks on a pipe.
type capped struct{ buf []byte }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}

	return len(p), nil
}
