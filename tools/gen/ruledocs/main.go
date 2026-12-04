// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/secruna/secruna/internal/scan/discover"
	builtin "github.com/secruna/secruna/rules"
)

// The files, relative to the repository root.
const (
	rulesDir   = "docs/scan/rules"
	indexPage  = "docs/scan/rules/README.md"
	limitsPage = "docs/scan/limits.md"
	limitsSrc  = "internal/scan/report/limits.md"
	fixtureDir = "rules"
)

func main() {
	os.Exit(run(".", os.Args[1:], os.Stdout, os.Stderr))
}

// run generates the pages below root. Exit codes: 0 written, 2 refused or
// could not run.
func run(root string, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("ruledocs", flag.ContinueOnError)
	fl.SetOutput(stderr)

	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return 2
	}

	limits, err := readBounded(os.DirFS(root), limitsSrc, maxLimitsSize)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ruledocs: %v\n", err)

		return 2
	}

	out, err := generate(input{
		Rules:    builtin.Files,
		Fixtures: os.DirFS(filepath.Join(root, fixtureDir)),
		Limits:   limits,
		Rows:     discover.Table(),
	})
	if err == nil {
		err = write(root, out)
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ruledocs: %v\n", err)

		return 2
	}

	_, _ = fmt.Fprintf(stdout, "ruledocs: %d files written below docs/scan\n", len(out))

	return 0
}

// readBounded reads one file of fsys and refuses one larger than limit.
func readBounded(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}

	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s larger than %d bytes", name, limit)
	}

	return data, nil
}

// write writes out below root and removes the rule pages under rulesDir that
// out does not hold, so that the page of a deleted rule does not remain.
func write(root string, out map[string][]byte) error {
	for name, data := range out {
		dst := filepath.Join(root, filepath.FromSlash(name))

		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // G301: a documentation directory of the repository
			return fmt.Errorf("create %s: %w", path.Dir(name), err)
		}

		if err := os.WriteFile(dst, data, 0o644); err != nil { //nolint:gosec // G306: a public documentation page
			return fmt.Errorf("write %s: %w", name, err)
		}
	}

	pages, err := filepath.Glob(filepath.Join(root, rulesDir, "SCN-*.md"))
	if err != nil {
		return fmt.Errorf("list %s: %w", rulesDir, err)
	}

	for _, p := range pages {
		if _, ok := out[path.Join(rulesDir, filepath.Base(p))]; ok {
			continue
		}

		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove stale page %s: %w", filepath.Base(p), err)
		}
	}

	return nil
}
