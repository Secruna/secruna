// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestPackageNeitherExecutesNorConnects is the structure test of this
// package (FR-1.20, rule R5): no file of this package, tests included, imports a
// package that starts a process (os/exec, syscall) or opens a connection
// (net, net/...), or calls os.StartProcess under any import name. So git is
// never executed and the test binary has no git child.
func TestPackageNeitherExecutesNorConnects(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files found: %v", err)
	}
	for _, problem := range checkFiles(t, files) {
		t.Error(problem)
	}
}

// TestModuleDependenciesNeitherExecuteNorConnect extends the rule
// to the packages of this module that the package imports, transitively: their
// non-test files obey the same rule. Standard-library packages are not walked
// (os itself depends on syscall); the direct-import rule covers them.
func TestModuleDependenciesNeitherExecuteNorConnect(t *testing.T) {
	t.Parallel()
	root, module := moduleRoot(t)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	queue := moduleImports(t, module, nonTest(files))
	seen := map[string]bool{}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(pkg, module+"/")))
		pkgFiles, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(nonTest(pkgFiles)) == 0 {
			t.Fatalf("%s: no Go files in %s: %v", pkg, dir, err)
		}
		for _, problem := range checkFiles(t, nonTest(pkgFiles)) {
			t.Error(problem)
		}
		queue = append(queue, moduleImports(t, module, nonTest(pkgFiles))...)
	}
	if len(seen) == 0 {
		t.Fatalf("no module dependency found; the walk checked nothing")
	}
}

// TestCheckFileCatchesRenamedImports is the self-test of the checker: an
// aliased or dot import of os cannot hide a StartProcess call.
func TestCheckFileCatchesRenamedImports(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		src  string
		want bool
	}{
		"plain":     {"package p\nimport \"os\"\nfunc f() { os.StartProcess(\"\", nil, nil) }\n", true},
		"aliased":   {"package p\nimport o \"os\"\nfunc f() { o.StartProcess(\"\", nil, nil) }\n", true},
		"dot":       {"package p\nimport . \"os\"\nfunc f() { StartProcess(\"\", nil, nil) }\n", true},
		"value":     {"package p\nimport o \"os\"\nvar start = o.StartProcess\n", true},
		"exec":      {"package p\nimport x \"os/exec\"\nvar _ = x.Command\n", true},
		"harmless":  {"package p\nimport o \"os\"\nfunc f() { o.Getwd() }\n", false},
		"other-pkg": {"package p\nimport os \"strings\"\nvar _ = os.StartProcess\n", false},
	} {
		f, err := parser.ParseFile(token.NewFileSet(), name+".go", tc.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if got := len(checkFile(name, f)) > 0; got != tc.want {
			t.Errorf("%s: problem found = %v, want %v", name, got, tc.want)
		}
	}
}

func checkFiles(t *testing.T, files []string) []string {
	t.Helper()
	var problems []string
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		problems = append(problems, checkFile(name, f)...)
	}
	return problems
}

// checkFile reports the forbidden imports of f and every use of
// StartProcess through any import name of os, including a dot import.
func checkFile(name string, f *ast.File) []string {
	var problems []string
	osNames := map[string]bool{}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			problems = append(problems, name+": unreadable import "+imp.Path.Value)
			continue
		}
		if forbiddenImport(path) {
			problems = append(problems, name+" imports "+strconv.Quote(path))
		}
		if path != "os" {
			continue
		}
		switch {
		case imp.Name == nil:
			osNames["os"] = true
		case imp.Name.Name == ".":
			problems = append(problems, name+" dot-imports os")
		case imp.Name.Name != "_":
			osNames[imp.Name.Name] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "StartProcess" {
			if id, ok := sel.X.(*ast.Ident); ok && osNames[id.Name] {
				problems = append(problems, name+" uses os.StartProcess")
			}
		}
		return true
	})
	return problems
}

func forbiddenImport(path string) bool {
	switch {
	case path == "os/exec", path == "syscall", path == "net", strings.HasPrefix(path, "net/"):
		return true
	case strings.HasPrefix(path, "golang.org/x/sys/"), strings.HasPrefix(path, "golang.org/x/net"):
		return true
	}
	return false
}

func TestForbiddenImportList(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"os/exec": true, "net": true, "net/http": true, "net/url": true, "syscall": true,
		"golang.org/x/sys/unix": true, "os": false, "io/fs": false, "network": false,
	} {
		if got := forbiddenImport(path); got != want {
			t.Errorf("forbiddenImport(%q) = %v, want %v", path, got, want)
		}
	}
}

func nonTest(files []string) []string {
	return slices.DeleteFunc(slices.Clone(files), func(f string) bool { return strings.HasSuffix(f, "_test.go") })
}

// moduleRoot returns the directory holding go.mod and the module path.
func moduleRoot(t *testing.T) (string, string) {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	for range 16 {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			for line := range strings.Lines(string(data)) {
				if m, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
					return dir, strings.TrimSpace(m)
				}
			}
			t.Fatalf("go.mod in %s has no module line", dir)
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("go.mod not found")
	return "", ""
}

// moduleImports returns the sorted imports of files that belong to module.
func moduleImports(t *testing.T, module string, files []string) []string {
	t.Helper()
	var out []string
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			if p, err := strconv.Unquote(imp.Path.Value); err == nil && strings.HasPrefix(p, module+"/") {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
