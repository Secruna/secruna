// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// secrunaVersionPath parses the non-test Go files of internal/cli and returns
// one message per package called on the path of "secruna version" and
// "secruna --version" that reaches, in the build graph (go list -deps output),
// a package that can contact a host or start a process (versionPathReach).
func secrunaVersionPath(t *testing.T, dir, graph string) []string {
	t.Helper()

	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no Go file read in %s (%v)", dir, err)
	}

	var files []*ast.File

	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		files = append(files, f)
	}

	bad := map[string]bool{"net/http": true, "net/rpc": true, "net/smtp": true, "crypto/tls": true, "os/exec": true, "plugin": true}
	for p := range secrunaNetworkImporters() {
		bad[p] = true
	}

	for p := range secrunaExecImporters() {
		bad[p] = true
	}

	return versionPathReach(files, graph, bad)
}

// versionPathReach walks the package of files from Run (which builds the
// cobra command tree and executes it), writeVersion (the action of both
// "version" and "--version"), every init function and every package-level
// initializer. It follows calls of the package's own top-level functions and
// does not enter function literals: those are the actions of commands, run
// only by their command, and the two version actions call only writeVersion.
// Each call of a function of an imported package is looked up in graph; a
// package that is in bad or reaches one through its imports is a problem.
func versionPathReach(files []*ast.File, graph string, bad map[string]bool) []string {
	funcs := map[string]*ast.FuncDecl{}
	fileOf := map[*ast.FuncDecl]*ast.File{}

	var inits []*ast.FuncDecl

	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}

			fileOf[fn] = f
			if fn.Name.Name == "init" {
				inits = append(inits, fn)
			} else {
				funcs[fn.Name.Name] = fn
			}
		}
	}

	var problems []string

	called := map[string]string{} // import path -> first caller
	seen := map[*ast.FuncDecl]bool{}

	var visit func(where string, node ast.Node, f *ast.File)

	walk := func(fn *ast.FuncDecl) {
		if !seen[fn] {
			seen[fn] = true
			visit(fn.Name.Name, fn.Body, fileOf[fn])
		}
	}

	visit = func(where string, node ast.Node, f *ast.File) {
		local := importNames(f)

		ast.Inspect(node, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}

			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if fn := funcs[fun.Name]; fn != nil {
					walk(fn)
				}
			case *ast.SelectorExpr:
				if x, ok := fun.X.(*ast.Ident); ok && local[x.Name] != "" {
					if _, done := called[local[x.Name]]; !done {
						called[local[x.Name]] = where + " calls " + x.Name + "." + fun.Sel.Name
					}
				}
			}

			return true
		})
	}

	for _, root := range []string{"Run", "writeVersion"} {
		if funcs[root] == nil {
			problems = append(problems, "func "+root+" is missing, so the path of \"secruna version\" was not checked")
			continue
		}

		walk(funcs[root])
	}

	if len(seen) < 3 {
		problems = append(problems, "the path of \"secruna version\" reached fewer than three functions: the construction of the command tree was not read")
	}

	for _, fn := range inits {
		walk(fn)
	}

	for _, f := range files {
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
				visit("a package-level initializer", g, f)
			}
		}
	}

	imports := map[string][]string{}

	for line := range strings.Lines(graph) {
		importPath, list, _ := strings.Cut(strings.TrimSpace(line), " ")
		imports[importPath] = strings.Fields(strings.Trim(list, "[]"))
	}

	for path, caller := range called {
		if reached := reachesBad(path, imports, bad); reached != "" {
			problems = append(problems, caller+", whose package "+path+" reaches "+reached+
				": \"secruna version\" could contact a host or start a process; update PRIVACY.md and docs/claims.md")
		}
	}

	slices.Sort(problems)

	return problems
}

// importNames maps the local name of each import of f to its path. An import
// without a name is known by the last element of its path, which is the
// package name of every import of internal/cli.
func importNames(f *ast.File) map[string]string {
	names := map[string]string{}

	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}

		local := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}

		names[local] = p
	}

	return names
}

// reachesBad returns the first package of bad that path is or imports,
// directly or not, or "" if none.
func reachesBad(path string, imports map[string][]string, bad map[string]bool) string {
	seen := map[string]bool{}
	stack := []string{path}

	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if seen[p] {
			continue
		}

		seen[p] = true
		if bad[p] {
			return p
		}

		stack = append(stack, imports[p]...)
	}

	return ""
}

// TestVersionPathReach proves that the check accepts a command tree whose
// construction calls only harmless packages, and fails when the construction,
// writeVersion, an init function or a package-level initializer calls a
// package that reaches an allowed network or execution importer.
func TestVersionPathReach(t *testing.T) {
	t.Parallel()

	const (
		good = `package cli
import (
	"fmt"
	srv "example.com/m/mcpserver"
	"example.com/m/text"
)
func Run(args []string) int { root := newRoot(); _ = text.Title("x"); return root.Execute() }
func newRoot() *cobra.Command {
	c := &cobra.Command{Run: func() { _ = writeVersion() }}
	c.AddCommand(newMCP())
	return c
}
func newMCP() *cobra.Command { return &cobra.Command{RunE: func() error { return srv.Serve() }} }
func writeVersion() int { fmt.Println("v"); return 0 }
`
		graph = "fmt [io]\nio []\nexample.com/m/text [fmt]\nexample.com/m/mcpserver [example.com/sdk]\nexample.com/sdk [net/http]\nnet/http [net]\n"
	)

	bad := map[string]bool{"net/http": true, "example.com/sdk": true}

	check := func(src string) []string {
		f, err := parser.ParseFile(token.NewFileSet(), "root.go", src, 0)
		if err != nil {
			return []string{"does not parse: " + err.Error()}
		}

		return versionPathReach([]*ast.File{f}, graph, bad)
	}

	if got := check(good); len(got) != 0 {
		t.Fatalf("the good shape fails: %q", got)
	}

	for name, edit := range map[string][2]string{
		"construction calls the server": {"c.AddCommand(newMCP())", "c.AddCommand(newMCP()); srv.Start()"},
		"constructor of a command":      {"return &cobra.Command{RunE", "srv.Start(); return &cobra.Command{RunE"},
		"writeVersion calls the server": {`fmt.Println("v")`, `fmt.Println("v"); srv.Start()`},
		"init calls the server":         {"func writeVersion", "func init() { srv.Start() }\nfunc writeVersion"},
		"initializer calls the server":  {"func writeVersion", "var s = srv.New()\nfunc writeVersion"},
		"Run missing":                   {"func Run(", "func run("},
		"writeVersion missing":          {"func writeVersion()", "func writeVersion2()"},
		"tree not built":                {"root := newRoot();", "var root *cobra.Command;"},
	} {
		if !strings.Contains(good, edit[0]) {
			t.Fatalf("%s: the edit does not apply", name)
		}

		if got := check(strings.Replace(good, edit[0], edit[1], 1)); len(got) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
}
