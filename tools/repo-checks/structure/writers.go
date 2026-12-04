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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Rule SEC-19 (requirement SEC-19 of the design notes): scan output has one write
// path. The wrapper file scans every serialised output for secrets before it writes it, so no other non-test file of
// the renderer packages may write: none names a standard stream, os.File or a function of os that opens, creates,
// renames or writes a file; none prints with fmt.Print*, print or println, or with fmt to anything but the address of
// a local buffer; none imports a logger or syscall; and none calls writeAtomic, the file write behind the wrapper. The
// check reads the syntax, not the types.
//
// One bypass is recorded debt, not hidden: WriteJSON in internal/scan/report/json.go writes the JSON result through
// writeAtomic without the wrapper (known debt, to be moved behind the wrapper). The bodies of those two functions
// are not checked, and every ok line names them; any other write in json.go is reported.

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

// streamImports are the packages that write to a standard stream or a file descriptor by themselves.
func streamImports() []string { return []string{"log", "log/slog", "syscall", "golang.org/x/sys/unix"} }

// Recorded debt: the functions of jsonFile whose bodies the rule does not check.
const (
	jsonFile       = "internal/scan/report/json.go"
	atomicWrite    = "writeAtomic"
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

		switch {
		case !inDir || strings.HasSuffix(file, "_test.go"):
			continue
		case file == wrapperFile:
			wrapper = true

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

	if checked > 0 && !wrapper {
		problems = append(problems, wrapperFile+" is absent, so no output is scanned for secrets before it is written")
	}

	return result{
		id:         "SEC-19",
		text:       "scan output is written only through " + wrapperFile + ", which scans it for secrets first",
		ok:         fmt.Sprintf("ok, none of the %d other files under internal/scan/report and internal/scan/sarif writes output outside %s%s", checked, wrapperFile, bypass),
		violations: problems,
	}
}

// outputWrites returns the violations of rule SEC-19 in one file, in the order of the source. An error never
// carries content of the file.
func outputWrites(root, file string) ([]string, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}

	src, err := io.ReadAll(io.LimitReader(f, maxGoFile+1))
	_ = f.Close()

	if err != nil || len(src) > maxGoFile {
		return nil, fmt.Errorf("it cannot be read within %d bytes", maxGoFile)
	}

	fset := token.NewFileSet()

	tree, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, errors.New("it does not parse")
	}

	var found []string

	report := func(n ast.Node, text string) {
		found = append(found, fmt.Sprintf("%s:%d: %s", file, fset.Position(n.Pos()).Line, text))
	}

	names := map[string]string{} // the name of an import in this file -> os or fmt

	for _, imp := range tree.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if slices.Contains(streamImports(), path) {
			report(imp, path+" is imported: it writes to a standard stream or a file descriptor outside the wrapper "+wrapperFile)
		}

		if path != "os" && path != "fmt" {
			continue
		}

		switch {
		case imp.Name == nil:
			names[path] = path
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
			return file != jsonFile || x.Recv != nil || x.Name.Name != "WriteJSON" && x.Name.Name != atomicWrite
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
		case *ast.SelectorExpr:
			if name := selected(x, names, "os"); slices.Contains(osWrites(), name) {
				report(x, "os."+name+" writes scan output outside the wrapper "+wrapperFile)
			}
		}

		return true
	})

	return found, nil
}

// selected returns the name that e selects from the package pkg (os or fmt), and "" when e is something else.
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
