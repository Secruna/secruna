// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const (
	// execAllowed is the only package below internal/scan that may start a
	// process: client version detection (scan-engine §1.3, SEC-13).
	execAllowed = "versions"
	// modulePath and scanDir name this module and the scan packages in it.
	modulePath = "github.com/secruna/secruna"
	scanDir    = "internal/scan"
)

// processStarters are the packages that can start a process: a nil list means
// that importing the package is enough, a list names the identifiers that do.
// A dot import of any of them counts, because its use cannot be told apart.
var processStarters = map[string][]string{ //nolint:gochecknoglobals // immutable test data
	"C":                        nil,
	"os/exec":                  nil,
	"golang.org/x/sys/execabs": nil,
	"os":                       {"StartProcess"},
	"syscall": {
		"CreateProcess", "CreateProcessAsUser", "Exec", "ForkExec", "StartProcess", "SYS_EXECVE", "SYS_FORK", "SYS_POSIX_SPAWN", "SYS_VFORK",
	},
	"golang.org/x/sys/unix":                      {"Exec", "SYS_EXECVE", "SYS_FORK", "SYS_POSIX_SPAWN", "SYS_VFORK"},
	"golang.org/x/sys/windows":                   {"CreateProcess", "CreateProcessAsUser", "ShellExecute"},
	"github.com/modelcontextprotocol/go-sdk/mcp": {"CommandTransport"},
}

// parseSource parses one Go file, for every operating system: build
// constraints are not evaluated.
func parseSource(t *testing.T, p string) *ast.File {
	t.Helper()

	f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}

	return f
}

// isSource reports a Go file that is part of the binary.
func isSource(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

// importPath is the path of an import declaration.
func importPath(t *testing.T, imp *ast.ImportSpec) string {
	t.Helper()

	p, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		t.Fatalf("import path %s: %v", imp.Path.Value, err)
	}

	return p
}

// execUsers returns, in walk order, the non-test Go files below root that can
// start a process (startsProcess), root-relative with / separators.
// Directories named testdata are skipped, as the go command skips them; test
// files are not part of the binary.
func execUsers(t *testing.T, root string) []string {
	t.Helper()

	var out []string

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "testdata" && p != root:
			return filepath.SkipDir
		case d.IsDir() || !isSource(d.Name()):
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}

		if startsProcess(t, parseSource(t, p)) {
			out = append(out, filepath.ToSlash(rel))
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}

	return out
}

// startsProcess reports whether f imports a package of processStarters that
// needs no more than that, dot-imports one, or uses one of the listed
// identifiers under any import name.
func startsProcess(t *testing.T, f *ast.File) bool {
	t.Helper()

	starters := map[string][]string{} // local package name -> identifiers

	for _, imp := range f.Imports {
		p := importPath(t, imp)

		names, listed := processStarters[p]
		if !listed {
			continue
		}

		local := path.Base(p)
		if imp.Name != nil {
			local = imp.Name.Name
		}

		if names == nil || local == "." {
			return true
		}

		starters[local] = names
	}

	found := false

	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(starters[id.Name], sel.Sel.Name) {
				found = true
			}
		}

		return !found
	})

	return found
}

// moduleImports returns the packages of this module that the non-test files of
// the directory dir import, as directories relative to the module root.
func moduleImports(t *testing.T, dir string) []string {
	t.Helper()

	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package: %v", err)
	}

	var out []string

	for _, e := range ents {
		if e.IsDir() || !isSource(e.Name()) {
			continue
		}

		for _, imp := range parseSource(t, filepath.Join(dir, e.Name())).Imports {
			if rel, ok := strings.CutPrefix(importPath(t, imp), modulePath+"/"); ok {
				out = append(out, rel)
			}
		}
	}

	return out
}

// dependencies returns, sorted, the packages of the module at root outside
// scanDir that a package below scanDir imports, directly or through others.
func dependencies(t *testing.T, root string) []string {
	t.Helper()

	var queue []string

	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(scanDir)), func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case !d.IsDir():
			return nil
		case d.Name() == "testdata":
			return filepath.SkipDir
		}

		queue = append(queue, moduleImports(t, p)...)

		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", scanDir, err)
	}

	seen := map[string]bool{}

	var out []string

	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]

		if seen[pkg] {
			continue
		}

		seen[pkg] = true
		queue = append(queue, moduleImports(t, filepath.Join(root, filepath.FromSlash(pkg)))...)

		if !strings.HasPrefix(pkg, scanDir+"/") {
			out = append(out, pkg)
		}
	}

	slices.Sort(out)

	return out
}

// dependencyExecUsers returns the files of the dependencies that can start a
// process, relative to the module root and in package order.
func dependencyExecUsers(t *testing.T, root string) []string {
	t.Helper()

	var out []string

	for _, pkg := range dependencies(t, root) {
		for _, f := range execUsers(t, filepath.Join(root, filepath.FromSlash(pkg))) {
			// Packages below pkg count only when they are dependencies too.
			if !strings.Contains(f, "/") {
				out = append(out, pkg+"/"+f)
			}
		}
	}

	return out
}

// outsideVersions are the files that execAllowed does not cover.
func outsideVersions(files []string) []string {
	return slices.DeleteFunc(slices.Clone(files), func(p string) bool { return strings.HasPrefix(p, execAllowed+"/") })
}

// TestExecConfinedToVersionDetection is a structure test (FR-1.20, SEC-13): below internal/scan only the version-detection package
// can start a process, and no package of this module that the scan packages
// depend on can, so no other stage starts a child process.
func TestExecConfinedToVersionDetection(t *testing.T) {
	t.Parallel()

	users := execUsers(t, ".")
	for _, p := range outsideVersions(users) {
		t.Errorf("%s starts a process; only %s/%s may", p, scanDir, execAllowed)
	}

	// The allow-list names a package that exists and uses the allowance.
	if len(outsideVersions(users)) == len(users) {
		t.Errorf("no file of %s/%s starts a process: the allow-list or the check is stale", scanDir, execAllowed)
	}

	root := filepath.Join("..", "..")

	for _, p := range dependencyExecUsers(t, root) {
		t.Errorf("%s starts a process and is a dependency of %s", p, scanDir)
	}

	// The engine resolves the user roots with this package.
	if deps := dependencies(t, root); !slices.Contains(deps, "internal/platform/paths") {
		t.Errorf("dependencies of %s = %v, want internal/platform/paths among them", scanDir, deps)
	}
}

// writeTree writes files (slash-separated name to source) below root.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()

	for name, src := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestExecConfinedNegativeControl feeds the check a tree with deliberately
// broken packages: every way to start a process outside versions must be
// caught, under any import name, while the same import in versions and in a
// test file, and harmless uses of the same packages, are not reported.
func TestExecConfinedNegativeControl(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"parse/run.go":          "package parse\n\nimport run \"os/exec\"\n\nvar _ = run.Command\n",
		"rules/alias.go":        "package rules\n\nimport system \"os\"\n\nvar _ = system.StartProcess\n",
		"rules/dot.go":          "package rules\n\nimport . \"os\"\n\nvar _ = StartProcess\n",
		"rules/fork.go":         "package rules\n\nimport \"syscall\"\n\nvar _ = syscall.ForkExec\n",
		"rules/raw.go":          "package rules\n\nimport \"syscall\"\n\nvar _ = syscall.SYS_EXECVE\n",
		"rules/replace.go":      "package rules\n\nimport sys \"syscall\"\n\nvar _ = sys.Exec\n",
		"rules/spawn.go":        "package rules\n\nimport \"os\"\n\nvar _ = os.StartProcess\n",
		"rules/start.go":        "package rules\n\nimport \"syscall\"\n\nvar _ = syscall.StartProcess\n",
		"rules/transport.go":    "package rules\n\nimport \"github.com/modelcontextprotocol/go-sdk/mcp\"\n\nvar _ mcp.CommandTransport\n",
		"rules/unix.go":         "package rules\n\nimport \"golang.org/x/sys/unix\"\n\nvar _ = unix.Exec\n",
		"rules/windows_only.go": "//go:build windows\n\npackage rules\n\nimport \"golang.org/x/sys/windows\"\n\nvar _ = windows.CreateProcess\n",
		"versions/detect.go":    "package versions\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/run_test.go":    "package engine\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/testdata/x.go":  "package x\n\nimport \"os/exec\"\n\nvar _ = exec.Command\n",
		"engine/clean.go":       "package engine\n\nimport (\n\t\"os\"\n\t\"syscall\"\n)\n\nvar _, _ = os.Open, syscall.ENOTDIR\n",
	})

	want := []string{
		"parse/run.go", "rules/alias.go", "rules/dot.go", "rules/fork.go", "rules/raw.go", "rules/replace.go", "rules/spawn.go",
		"rules/start.go", "rules/transport.go", "rules/unix.go", "rules/windows_only.go",
	}
	if diff := cmp.Diff(want, outsideVersions(execUsers(t, root))); diff != "" {
		t.Errorf("reported files (-want +got):\n%s", diff)
	}
}

// TestExecDependencyNegativeControl feeds the dependency check a module in
// which a scan package reaches os/exec through two other packages: that file
// is reported, one of a package that nothing imports is not.
func TestExecDependencyNegativeControl(t *testing.T) {
	t.Parallel()

	const run = "import \"os/exec\"\n\nvar _ = exec.Command\n"

	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"internal/scan/engine/a.go":      "package engine\n\nimport _ \"" + modulePath + "/internal/platform/paths\"\n",
		"internal/scan/versions/v.go":    "package versions\n\n" + run,
		"internal/platform/paths/p.go":   "package paths\n\nimport _ \"" + modulePath + "/pkg/helper\"\n",
		"internal/platform/paths/x/x.go": "package x\n\n" + run,
		"pkg/helper/h.go":                "package helper\n\n" + run,
		"pkg/unused/u.go":                "package unused\n\n" + run,
	})

	if diff := cmp.Diff([]string{"internal/platform/paths", "pkg/helper"}, dependencies(t, root)); diff != "" {
		t.Errorf("dependencies (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{"pkg/helper/h.go"}, dependencyExecUsers(t, root)); diff != "" {
		t.Errorf("reported dependency files (-want +got):\n%s", diff)
	}
}
