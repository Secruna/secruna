// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package boundary

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// maxFile bounds the bytes read from one file; a larger file in scope is "could not run".
const maxFile = 8 << 20

var (
	// modulePattern matches a reference to the platform repository or module, or to the former ee module of this one.
	modulePattern = regexp.MustCompile(`(?i)\bsecruna/platform\b|\bgithub\.com/secruna/secruna/ee\b`)

	// pathPattern matches a path under ee/, web/ or deploy/ that starts a token (not ".../web/" inside another path),
	// and a directory switch to one of them (go -C ee, pnpm --dir web, cd deploy).
	pathPattern = regexp.MustCompile("(?:^|[\\s\"'`=(\\[{,:;|>])(?:\\./)?(?:ee|web|deploy)/|(?:-C|--dir|-chdir=|cd)\\s*(?:\\./)?(?:ee|web|deploy)\\b")
)

// Class is what the check looks for in a file.
type Class int

const (
	// Skip is a file out of scope.
	Skip Class = iota
	// Modules is a file checked for module references only.
	Modules
	// All is a file checked for module references and platform paths.
	All
)

// Classify returns the class of a repository path (slash-separated, relative to the root).
func Classify(name string) Class {
	base := path.Base(name)

	switch {
	case name == "tools/repo-checks/boundary/boundary.go" || name == "tools/repo-checks/boundary/boundary_test.go" || name == "tools/repo-checks/boundary/doc.go":
		// Only the pattern definitions, documentation and planted test inputs are exempt.
		return Skip
	case base == "go.mod" || base == "go.work":
		return All
	case strings.HasSuffix(base, ".go"):
		if name == "testdata" || strings.HasPrefix(name, "testdata/") || strings.Contains(name, "/testdata/") {
			return Modules
		}

		if strings.HasSuffix(base, "_test.go") {
			return Modules
		}

		return All
	case path.Ext(base) == ".py" || path.Ext(base) == ".sh" || path.Ext(base) == ".js" || path.Ext(base) == ".ts" || path.Ext(base) == ".tsx" || path.Ext(base) == ".cjs" || path.Ext(base) == ".mjs" || path.Ext(base) == ".jsx" || path.Ext(base) == ".ps1" || name == "tools/go" || strings.HasPrefix(name, ".githooks/") || strings.HasSuffix(base, "Dockerfile"):
		if strings.HasPrefix(name, "testdata/") || strings.Contains(name, "/testdata/") {
			return Skip
		}

		if strings.HasSuffix(base, "_test.py") || strings.HasSuffix(base, "_test.sh") || strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".test.js") {
			return Modules
		}

		return All
	case name == "Makefile" || name == ".goreleaser.yaml":
		return All
	case path.Dir(name) == ".github/workflows" && (path.Ext(name) == ".yml" || path.Ext(name) == ".yaml"):
		return All
	default:
		return Skip
	}
}

// Find returns one line "<name>:<line>: <what>" per violation in content of the class.
func Find(name string, class Class, content string) []string {
	var found []string

	for index, line := range strings.Split(content, "\n") {
		switch {
		case class == Skip:
		case modulePattern.MatchString(line):
			found = append(found, fmt.Sprintf("%s:%d: references the platform repository or module: %q", name, index+1, modulePattern.FindString(line)))
		case class == All && pathPattern.MatchString(line):
			found = append(found, fmt.Sprintf("%s:%d: references a path of the platform tree: %q",
				name, index+1, strings.TrimSpace(pathPattern.FindString(line))))
		}
	}

	return found
}

// Check returns the violations in the files under root; names are slash-separated and relative to root. A listed
// file that no longer exists on disk is skipped (git still lists a deletion that is not staged).
func Check(root string, names []string) (violations []string, checked int, err error) {
	for _, name := range names {
		class := Classify(name)
		if class == Skip {
			continue
		}

		content, err := read(filepath.Join(root, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", name, err)
		}

		checked++

		violations = append(violations, Find(name, class, content)...)
	}

	return violations, checked, nil
}

func read(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close() //nolint:errcheck // read-only file; a read error surfaces from ReadAll

	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("larger than %d bytes", maxFile)
	}

	return string(data), err
}

// Main runs the check on the repository at -root (default ".") and returns its exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("boundary", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		errOut.Printf("boundary: usage: boundary [-root DIR]\n")

		return exit(out, errOut, kit.ExitCannotRun)
	}

	names, err := kit.Files(ctx, *root)

	var (
		violations []string
		checked    int
	)

	if err == nil {
		violations, checked, err = Check(*root, names)
	}

	if err == nil && checked == 0 {
		err = errors.New("no file in scope (go.mod, Go source, Makefile, .goreleaser.yaml, workflows)")
	}

	if err != nil {
		errOut.Printf("boundary: the check did not run: %v\n", err)

		return exit(out, errOut, kit.ExitCannotRun)
	}

	for _, violation := range violations {
		out.Printf("%s\n", violation)
	}

	out.Printf("boundary: %d files checked, %d violations\n", checked, len(violations))

	if len(violations) > 0 {
		return exit(out, errOut, kit.ExitViolation)
	}

	return exit(out, errOut, kit.ExitClean)
}

func exit(out, errOut *kit.Printer, code int) int {
	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}
