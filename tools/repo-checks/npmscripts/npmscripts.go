// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package npmscripts

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// scanned returns the directories whose package.json files are published npm
// packages or the generator's templates for them.
func scanned() []string { return []string{"integrations/npm/", "tools/gen/npm/"} }

// hooks returns the lifecycle scripts npm runs when a package is installed.
func hooks() []string {
	return []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"}
}

// maxManifest bounds a package.json; a larger one is refused, not read.
const maxManifest = 1 << 20

// Main runs the check over the repository at -root and returns its exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("npmscripts", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	if flags.NArg() > 0 {
		errOut := kit.NewPrinter(stderr)
		errOut.Printf("npmscripts: unexpected argument %q\n", flags.Arg(0))

		return kit.ExitCannotRun
	}

	files, err := kit.Files(ctx, *root)
	if err != nil {
		errOut := kit.NewPrinter(stderr)
		errOut.Printf("npmscripts: %v\n", err)

		return kit.ExitCannotRun
	}

	return Check(*root, files, stdout, stderr)
}

// Check reads every package.json among files (slash paths relative to root)
// that lies in a scanned directory, and reports each install-time hook.
func Check(root string, files []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)
	manifests, problems := 0, 0

	for _, name := range files {
		if path.Base(name) != "package.json" || !inScope(name) {
			continue
		}

		found, err := hooksOf(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			errOut.Printf("npmscripts: %s: %v\n", name, err)

			return kit.ExitCannotRun
		}

		manifests++

		for _, hook := range found {
			out.Printf("%s: install-time script %q is not allowed (NFR-0.6)\n", name, hook)
		}

		problems += len(found)
	}

	if manifests == 0 {
		errOut.Printf("npmscripts: no package.json found under %s: the check did not run\n", strings.Join(scanned(), ", "))

		return kit.ExitCannotRun
	}

	out.Printf("npmscripts: %d package.json files, %d problems\n", manifests, problems)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case problems > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func inScope(name string) bool {
	for _, dir := range scanned() {
		if strings.HasPrefix(name, dir) {
			return true
		}
	}

	return false
}

var errTooLarge = errors.New("larger than 1 MiB")

// hooksOf returns, in lifecycle order, the install-time hooks that the
// package.json at file declares.
func hooksOf(file string) ([]string, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("stat: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("manifest is not a regular file")
	}
	if info.Size() > maxManifest {
		return nil, errTooLarge
	}

	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	content, err := readManifest(f)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close: %w", closeErr)
	}

	var pkg *struct {
		Scripts map[string]json.RawMessage `json:"scripts"`
		Gypfile bool                       `json:"gypfile"`
	}

	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if pkg == nil {
		return nil, errors.New("manifest must be an object")
	}

	var found []string

	for _, hook := range hooks() {
		if _, ok := pkg.Scripts[hook]; ok {
			found = append(found, hook)
		}
	}
	if pkg.Gypfile {
		found = append(found, "gypfile (implicit node-gyp install)")
	}
	// Presence alone is refused, including a symlink, without reading its contents.
	_, err = os.Lstat(filepath.Join(filepath.Dir(file), "binding.gyp"))
	switch {
	case err == nil:
		found = append(found, "binding.gyp (implicit node-gyp install)")
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("stat binding.gyp: %w", err)
	}

	return found, nil
}

// readManifest also bounds reads if the manifest grows after the size check.
func readManifest(r io.Reader) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	if len(content) > maxManifest {
		return nil, errTooLarge
	}

	return content, nil
}
