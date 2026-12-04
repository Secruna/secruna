// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// execAllowed is the only package below internal/scan that may start a
// process: client version detection (scan-engine §1.3, SEC-13).
const execAllowed = "versions"

// execUsers returns, in walk order, the non-test Go files below root that
// import os/exec or call os.StartProcess, root-relative with / separators.
// Directories named testdata are skipped, as the go command skips them; test
// files are not part of the binary.
func execUsers(t *testing.T, root string) []string {
	t.Helper()

	var out []string

	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "testdata" && p != root:
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go"):
			return nil
		}

		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}

		if startsProcess(f) {
			out = append(out, filepath.ToSlash(rel))
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}

	return out
}

// startsProcess reports whether f imports os/exec, under any name, or calls
// os.StartProcess.
func startsProcess(f *ast.File) bool {
	for _, imp := range f.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err == nil && path == "os/exec" {
			return true
		}
	}

	found := false

	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "os" && sel.Sel.Name == "StartProcess" {
				found = true
			}
		}

		return !found
	})

	return found
}

// TestExecConfinedToVersionDetection is a structure test (FR-1.20, SEC-13): below internal/scan only the version-detection package
// imports os/exec or calls os.StartProcess, so no other stage can start a
// child process.
func TestExecConfinedToVersionDetection(t *testing.T) {
	t.Parallel()

	for _, p := range execUsers(t, ".") {
		if !strings.HasPrefix(p, execAllowed+"/") {
			t.Errorf("%s starts a process; only internal/scan/%s may", p, execAllowed)
		}
	}
}

// TestExecConfinedNegativeControl feeds the check a tree with a
// deliberately broken package: an aliased os/exec import and an
// os.StartProcess call outside versions must be caught, while the same
// import in versions and in a test file is not reported.
func TestExecConfinedNegativeControl(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	files := map[string]string{
		"parse/run.go":         "package parse\n\nimport run \"os/exec\"\n\nvar _ = run.Command\n",
		"rules/spawn.go":       "package rules\n\nimport \"os\"\n\nvar _ = os.StartProcess\n",
		"versions/detect.go":   "package versions\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/run_test.go":   "package engine\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/testdata/x.go": "package x\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/clean.go":      "package engine\n\nimport \"os\"\n\nvar _ = os.Open\n",
	}

	for name, src := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var bad []string

	for _, p := range execUsers(t, root) {
		if !strings.HasPrefix(p, execAllowed+"/") {
			bad = append(bad, p)
		}
	}

	if diff := cmp.Diff([]string{"parse/run.go", "rules/spawn.go"}, bad); diff != "" {
		t.Errorf("reported files (-want +got):\n%s", diff)
	}
}
