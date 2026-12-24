// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Rule SEC-19 (requirement SEC-19 of the design notes): scan output has one write
// path. The wrapper file scans every serialised output for secrets before it writes it, so no other non-test file of
// the renderer packages may write: none names a standard stream, os.File or a function of os that opens, creates,
// renames or writes a file; none prints with fmt.Print*, print or println, or with fmt to anything but the address of
// a local buffer; none copies or encodes with io or encoding/json to anything but the address of a local buffer; none
// imports a logger or syscall; and none calls writeAtomic, the file write behind the wrapper. The wrapper file itself
// must import pkg/secrets and call its Detect, and the rule fails when it checked no file at all. The check reads the
// syntax, not the types: a method Write on a writer that a renderer is handed is not seen (recorded debt).
//
// One bypass is recorded debt, not hidden: WriteJSON in internal/scan/report/json.go writes the JSON result through
// writeAtomic without the wrapper (known debt, to be moved behind the wrapper). The bodies of those two functions
// are not checked, and every ok line names them; any other write in json.go is reported. So that the bypass stays
// unused, no non-test file of the tree may name report.WriteJSON or, inside its own package, call it; a file outside
// the renderer packages is checked for that alone.

const (
	wrapperFile = "internal/scan/report/safewriter.go"
	maxGoFile   = 1 << 20 // bytes read from one Go file
)

// rendererDirs are the directories, with their sub-directories, whose files the rule reads.
func rendererDirs() []string { return []string{"internal/scan/report/", "internal/scan/sarif/"} }

// osWrites are the names of package os that the rule refuses outside the wrapper.
func osWrites() []string {
	return []string{
		"Stdout", "Stderr", "File", "Create", "CreateTemp", "OpenFile", "OpenInRoot", "OpenRoot", "WriteFile", "NewFile",
		"Rename", "Link", "Symlink", "Truncate",
	}
}

// writerCalls are the functions, by import path, that write to the writer of their first argument.
func writerCalls() map[string][]string {
	return map[string][]string{"io": {"Copy", "CopyBuffer", "CopyN", "WriteString"}, "encoding/json": {"NewEncoder"}}
}

// detectPackage is the package whose Detect the wrapper must call.
const detectPackage = "github.com/secruna/secruna/pkg/secrets"

// streamImports are the packages that write to a standard stream or a file descriptor by themselves.
func streamImports() []string { return []string{"log", "log/slog", "syscall", "golang.org/x/sys/unix"} }

// Recorded debt: the functions of jsonFile whose bodies the rule does not check.
const (
	jsonFile       = "internal/scan/report/json.go"
	atomicWrite    = "writeAtomic"
	jsonBypass     = "WriteJSON"
	reportDir      = "internal/scan/report"
	reportPackage  = "github.com/secruna/secruna/" + reportDir
	recordedBypass = "; recorded debt, not checked: WriteJSON and writeAtomic in " + jsonFile +
		" write the JSON result without the wrapper"
)

// checkWriters applies rule SEC-19 to files, the Go files of the tree relative to root. A file that cannot be read
// or parsed is a violation, and so is a renderer package without the wrapper file: nothing then scans its output.
func checkWriters(root string, files []string) result {
	var problems []string

	checked, wrapper, bypass := 0, false, ""

	for _, file := range files {
		inDir := slices.ContainsFunc(rendererDirs(), func(dir string) bool { return strings.HasPrefix(file, dir) })

		if strings.HasSuffix(file, "_test.go") {
			continue
		}

		calls, err := bypassCalls(root, file)
		if err != nil && !inDir { // the checks below report an unreadable renderer or wrapper
			calls = []string{fmt.Sprintf("%s: %v, so whether it calls %s is unknown", file, err, jsonBypass)}
		}

		problems = append(problems, calls...)

		switch {
		case !inDir:
			continue
		case file == wrapperFile:
			wrapper = true

			if err := wrapperScans(root); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v, so it does not scan the output it writes", file, err))
			}

			continue
		}

		checked++

		if file == jsonFile {
			bypass = recordedBypass
		}

		found, err := outputWrites(root, file)
		if err != nil {
			found = []string{fmt.Sprintf("%s: %v, so what it writes is unknown", file, err)}
		}

		problems = append(problems, found...)
	}

	switch {
	case checked == 0:
		problems = append(problems, "no Go file other than the wrapper under internal/scan/report or internal/scan/sarif, so the rule checked nothing")
	case !wrapper:
		problems = append(problems, wrapperFile+" is absent, so no output is scanned for secrets before it is written")
	}

	return result{
		id:         "SEC-19",
		text:       "scan output is written only through " + wrapperFile + ", which scans it for secrets first",
		ok:         fmt.Sprintf("ok, none of the %d other files under internal/scan/report and internal/scan/sarif writes output outside %s%s", checked, wrapperFile, bypass),
		violations: problems,
	}
}

// bypassCalls returns the uses of report.WriteJSON in one file, in the order of the source: by the import name of the
// report package, or by its bare name inside that package. An error never carries content of the file.
func bypassCalls(root, file string) ([]string, error) {
	fset := token.NewFileSet()

	tree, err := parseGo(root, file, fset)
	if err != nil {
		return nil, err
	}

	var found []string

	names := map[string]string{}

	for _, imp := range tree.Imports {
		if path, _ := strconv.Unquote(imp.Path.Value); path != reportPackage {
			continue
		}

		switch {
		case imp.Name == nil:
			names["report"] = reportPackage
		case imp.Name.Name == ".":
			found = append(found, fmt.Sprintf("%s:%d: %s is imported with a dot, so its use cannot be checked", file, fset.Position(imp.Pos()).Line, reportDir))
		default:
			names[imp.Name.Name] = reportPackage
		}
	}

	inPackage := path.Dir(file) == reportDir

	ast.Inspect(tree, func(n ast.Node) bool {
		name := ""

		switch x := n.(type) {
		case *ast.SelectorExpr:
			if selected(x, names, reportPackage) == jsonBypass {
				name = "report." + jsonBypass
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && inPackage && id.Name == jsonBypass {
				name = jsonBypass
			}
		}

		if name != "" {
			found = append(found, fmt.Sprintf("%s:%d: %s writes the result without the late scan: render it and hand the bytes to SafeWriter", file, fset.Position(n.Pos()).Line, name))
		}

		return true
	})

	return found, nil
}

// outputWrites returns the violations of rule SEC-19 in one file, in the order of the source. An error never
// carries content of the file.
func outputWrites(root, file string) ([]string, error) {
	fset := token.NewFileSet()

	tree, err := parseGo(root, file, fset)
	if err != nil {
		return nil, err
	}

	var found []string

	report := func(n ast.Node, text string) {
		found = append(found, fmt.Sprintf("%s:%d: %s", file, fset.Position(n.Pos()).Line, text))
	}

	names := map[string]string{} // the name of an import in this file -> os, fmt, io or encoding/json

	for _, imp := range tree.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if slices.Contains(streamImports(), path) {
			report(imp, path+" is imported: it writes to a standard stream or a file descriptor outside the wrapper "+wrapperFile)
		}

		if path != "os" && path != "fmt" && writerCalls()[path] == nil {
			continue
		}

		switch {
		case imp.Name == nil:
			names[path[strings.LastIndex(path, "/")+1:]] = path
		case imp.Name.Name == ".":
			report(imp, path+" is imported with a dot, so its use cannot be checked")
		case imp.Name.Name != "_":
			names[imp.Name.Name] = path
		}
	}

	ast.Inspect(tree, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			// Recorded debt: named in the ok line instead.
			return file != jsonFile || x.Recv != nil || x.Name.Name != jsonBypass && x.Name.Name != atomicWrite
		case *ast.CallExpr:
			name := selected(x.Fun, names, "fmt")

			switch id, _ := x.Fun.(*ast.Ident); {
			case strings.HasPrefix(name, "Fprint") && !toLocalBuffer(x.Args):
				report(x, "fmt."+name+" writes to a writer that is not a local buffer (&name): build the bytes and hand them to "+wrapperFile)
			case strings.HasPrefix(name, "Print"):
				report(x, "fmt."+name+" writes to the standard output outside the wrapper "+wrapperFile)
			case id != nil && (id.Name == "print" || id.Name == "println"):
				report(x, id.Name+" writes to the standard error stream outside the wrapper "+wrapperFile)
			case id != nil && id.Name == atomicWrite:
				report(x, atomicWrite+" writes a file without the late scan: hand the bytes to SafeWriter.ToFile")
			}

			for path, funcs := range writerCalls() {
				if fn := selected(x.Fun, names, path); slices.Contains(funcs, fn) && !toLocalBuffer(x.Args) {
					report(x, path+"."+fn+" writes to a writer that is not a local buffer (&name): build the bytes and hand them to "+wrapperFile)
				}
			}
		case *ast.SelectorExpr:
			if name := selected(x, names, "os"); slices.Contains(osWrites(), name) {
				report(x, "os."+name+" writes scan output outside the wrapper "+wrapperFile)
			}
		}

		return true
	})

	return found, nil
}

// parseGo reads and parses one Go file of the tree. An error never carries content of the file.
func parseGo(root, file string, fset *token.FileSet) (*ast.File, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}

	src, err := io.ReadAll(io.LimitReader(f, maxGoFile+1))
	_ = f.Close()

	if err != nil || len(src) > maxGoFile {
		return nil, fmt.Errorf("it cannot be read within %d bytes", maxGoFile)
	}

	tree, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, errors.New("it does not parse")
	}

	return tree, nil
}

// wrapperScans reports, as an error, a wrapper file that does not import pkg/secrets or never calls its Detect: a
// file of that name that writes without the scan would otherwise pass the rule by its name alone.
func wrapperScans(root string) error {
	tree, err := parseGo(root, wrapperFile, token.NewFileSet())
	if err != nil {
		return err
	}

	names := map[string]string{}

	for _, imp := range tree.Imports {
		if path, _ := strconv.Unquote(imp.Path.Value); path == detectPackage {
			name := "secrets"
			if imp.Name != nil {
				name = imp.Name.Name
			}

			names[name] = path
		}
	}

	calls := false

	ast.Inspect(tree, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && selected(c.Fun, names, detectPackage) == "Detect" {
			calls = true
		}

		return !calls
	})

	if !calls {
		return errors.New("it calls no Detect of " + detectPackage)
	}

	return nil
}

// selected returns the name that e selects from the package with the import path pkg, and "" when e is something else.
func selected(e ast.Expr, names map[string]string, pkg string) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}

	if x, ok := sel.X.(*ast.Ident); !ok || names[x.Name] != pkg {
		return ""
	}

	return sel.Sel.Name
}

// toLocalBuffer reports whether the first argument of a call is the address of a name, as in &buf.
func toLocalBuffer(args []ast.Expr) bool {
	if len(args) == 0 {
		return false
	}

	addr, ok := args[0].(*ast.UnaryExpr)
	if !ok || addr.Op != token.AND {
		return false
	}

	_, ok = addr.X.(*ast.Ident)

	return ok
}
