// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	// commonGOARCH is the architecture of the GitHub runners whose lists of
	// passed tests the job determinism compares.
	commonGOARCH = "amd64"
	// maxListBytes bounds a list of passed tests.
	maxListBytes = 16 << 20
)

// goosName is the form of a GOOS value.
var goosName = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// commonCommand parses the flags of common, reads the list of passed tests
// and writes the lines of the tests built for every -goos to -out.
func commonCommand(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("common", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	root, out := f.String("root", ".", ""), f.String("out", "", "")
	goosList := f.String("goos", "linux,windows", "")
	if err := f.Parse(args); err != nil || *out == "" || f.NArg() != 1 {
		return errors.New("common needs -out and one LIST")
	}
	var goos []string
	for _, g := range strings.Split(*goosList, ",") {
		if !goosName.MatchString(g) || slices.Contains(goos, g) {
			return fmt.Errorf("-goos %q: want a comma-separated list of distinct GOOS values", *goosList)
		}
		goos = append(goos, g)
	}
	list, err := os.ReadFile(f.Arg(0))
	if err != nil {
		return err
	}
	if len(list) > maxListBytes {
		return fmt.Errorf("%s: larger than %d bytes", f.Arg(0), maxListBytes)
	}
	kept, report, err := common(*root, goos, list)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, kept, 0o600); err != nil { //nolint:gosec // G703: the list file named by the operator's -out
		return err
	}
	_, err = stdout.Write(report)
	return err
}

// common keeps the lines "<package> <Test>[/<subtest>...]" of list whose
// top-level test function is declared in a _test.go file of the package that
// go/build includes for each of goos (on commonGOARCH, without build tags),
// in the internal or the external test package. A line of a test built for
// only some of them is left out and named in the report. A malformed line, a
// package outside the module of root, a test declared for none of goos, an
// empty list or an empty result is an error: the comparison never passes on
// a list it could not read.
func common(root string, goos []string, list []byte) ([]byte, []byte, error) {
	module, err := modulePath(root)
	if err != nil {
		return nil, nil, err
	}
	decls := map[string][]map[string]bool{} // package -> per goos, the declared functions
	var kept, report bytes.Buffer
	w := kit.NewPrinter(&report)
	total, excluded := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(list))
	sc.Buffer(make([]byte, 0, 64<<10), maxListBytes)
	for sc.Scan() {
		line := sc.Text()
		total++
		pkg, test, ok := strings.Cut(line, " ")
		top, _, _ := strings.Cut(test, "/")
		if !ok || pkg == "" || !token.IsIdentifier(top) {
			return nil, nil, fmt.Errorf("line %d %q: want \"<package> <Test>[/<subtest>]\"", total, truncate(line, 100))
		}
		perOS, seen := decls[pkg]
		if !seen {
			dir, err := packageDir(root, module, pkg)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", total, err)
			}
			for _, g := range goos {
				funcs, err := testFuncs(dir, g)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", pkg, err)
				}
				perOS = append(perOS, funcs)
			}
			decls[pkg] = perOS
		}
		var builtFor []string
		for i, g := range goos {
			if perOS[i][top] {
				builtFor = append(builtFor, g)
			}
		}
		switch len(builtFor) {
		case len(goos):
			kept.WriteString(line + "\n")
		case 0:
			return nil, nil, fmt.Errorf("line %d: %s declares no %s in a _test.go file built for %s", total, pkg, top, strings.Join(goos, " or "))
		default:
			excluded++
			w.Printf("determinism: excluded, built for %s only: %s\n", strings.Join(builtFor, ","), line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if kept.Len() == 0 {
		return nil, nil, fmt.Errorf("no test of the %d lines is built for %s", total, strings.Join(goos, " and "))
	}
	w.Printf("determinism: %d of %d passed tests are built for %s; %d built for only some of them are excluded\n",
		total-excluded, total, strings.Join(goos, " and "), excluded)
	return kept.Bytes(), report.Bytes(), w.Err()
}

// modulePath reads the module path of root/go.mod.
func modulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module")
		if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		rest, _, _ = strings.Cut(rest, "//")
		mod := strings.TrimSpace(rest)
		if unquoted, err := strconv.Unquote(mod); err == nil {
			mod = unquoted
		}
		if mod != "" {
			return mod, nil
		}
	}
	return "", fmt.Errorf("%s: no module line", filepath.Join(root, "go.mod"))
}

// packageDir is the directory of the import path pkg of module below root.
func packageDir(root, module, pkg string) (string, error) {
	rel, ok := strings.CutPrefix(pkg, module)
	if !ok || (rel != "" && rel[0] != '/') || strings.Contains(rel, "..") {
		return "", fmt.Errorf("package %s is not in module %s", pkg, module)
	}
	dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() { //nolint:gosec // G703: a package directory below the operator's -root.
		return "", fmt.Errorf("package %s: no directory %s", pkg, dir)
	}
	return dir, nil
}

// testFuncs lists the functions without receiver of the _test.go files in
// dir that go/build includes for goos on commonGOARCH.
func testFuncs(dir, goos string) (map[string]bool, error) {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.BuildTags = goos, commonGOARCH, nil
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	funcs := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		match, err := ctx.MatchFile(dir, e.Name())
		if err != nil {
			return nil, err
		}
		if !match {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
				funcs[fn.Name.Name] = true
			}
		}
	}
	return funcs, nil
}
