// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package headers

import (
	"bufio"
	"context"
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

// OpenSource is the identifier of every source file of the repository.
const OpenSource = "Apache-2.0"

// headerLines is how many lines from the top of a file may precede the
// identifier (a shebang, a build constraint, the copyright line).
const headerLines = 6

const marker = "SPDX-License-Identifier:"

// Expected returns the identifier that a file must carry, and false when the
// file is not a source file that needs a header.
func Expected(name string) (string, bool) {
	if !isSource(name) {
		return "", false
	}

	return OpenSource, true
}

func isSource(name string) bool {
	if strings.Contains("/"+name, "/testdata/") || strings.HasSuffix(name, ".gen.go") {
		return false
	}

	switch path.Ext(name) {
	case ".go", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".css", ".sh":
		return true
	default:
		return strings.HasPrefix(name, ".githooks/")
	}
}

// Identifier returns the SPDX identifier found in the first lines of r, or
// the empty string.
func Identifier(r io.Reader) (string, error) {
	scanner := bufio.NewScanner(r)

	for line := 0; line < headerLines && scanner.Scan(); line++ {
		if _, after, ok := strings.Cut(scanner.Text(), marker); ok {
			return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(after), "*/")), nil
		}
	}

	if err := scanner.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return "", fmt.Errorf("read header: %w", err)
	}

	return "", nil
}

// Main runs the check and returns its exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("headers", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	files, err := kit.Files(ctx, *root)
	if err != nil {
		errOut.Printf("headers: %v\n", err)

		return kit.ExitCannotRun
	}

	checked, bad, err := check(*root, files, out)
	if err != nil {
		errOut.Printf("headers: %v\n", err)

		return kit.ExitInternal
	}

	if checked == 0 {
		errOut.Printf("headers: no source file found: the check did not run\n")

		return kit.ExitCannotRun
	}

	out.Printf("headers: %d source files checked, %d without the expected SPDX identifier\n", checked, bad)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case bad > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func check(root string, files []string, out *kit.Printer) (checked, bad int, err error) {
	for _, name := range files {
		want, ok := Expected(name)
		if !ok {
			continue
		}

		got, err := identifierOf(filepath.Join(root, filepath.FromSlash(name)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return checked, bad, err
		}

		checked++

		if got != want {
			bad++

			out.Printf("%s: SPDX identifier is %q, want %q\n", name, got, want)
		}
	}

	return checked, bad, nil
}

func identifierOf(path string) (id string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}

	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close: %w", closeErr)
		}
	}()

	return Identifier(file)
}
