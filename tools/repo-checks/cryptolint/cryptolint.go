// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cryptolint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	signPath  = "github.com/secruna/secruna/pkg/sign"
	timeout   = 10 * time.Minute // for go list over a module
	maxOutput = 256 << 20        // bytes read from each output of go list
	advice    = "compare with the Equal method of the type, which never matches an absent value " +
		"(hmac.Equal and subtle.ConstantTimeCompare match two empty values)"
)

// protectedTypes are the types of pkg/sign whose values are compared only in constant time.
func protectedTypes() []string { return []string{"MAC", "Nonce", "Token"} }

// variableTime are the functions that compare their arguments in variable time.
func variableTime() []string { return []string{"bytes.Compare", "bytes.Equal", "reflect.DeepEqual"} }

// Main runs the check on the module in the directory of -C (default: the current directory).
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cryptolint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "the module directory")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return kit.ExitCannotRun
	}

	return Run(ctx, *dir, nil, stdout, stderr)
}

// Run checks the non-test files of every package of ./... in dir, with the variables env added to the environment
// of go list. It prints one line per finding to stdout and returns kit.ExitViolation when there is one,
// kit.ExitCannotRun when the packages do not load.
func Run(ctx context.Context, dir string, env []string, stdout, stderr io.Writer) int {
	root, err := filepath.Abs(dir)
	if err == nil {
		root, err = filepath.EvalSymlinks(root) // go list reports the directories with the links resolved
	}

	var files []string
	if err == nil {
		files, err = observeTree(root)
	}

	if err == nil {
		var findings []string

		var checked int

		findings, checked, err = check(ctx, root, env, files)
		if err == nil {
			return report(findings, checked, stdout, stderr)
		}
	}

	if _, perr := fmt.Fprintf(stderr, "cryptolint: %v\n", err); perr != nil {
		return kit.ExitInternal
	}

	return kit.ExitCannotRun
}

func report(findings []string, checked int, stdout, stderr io.Writer) int {
	out := kit.NewPrinter(stdout)
	for _, f := range findings {
		out.Printf("%s\n", f)
	}

	errOut := kit.NewPrinter(stderr)
	errOut.Printf("cryptolint: %d packages checked, %d findings\n", checked, len(findings))

	switch {
	case errors.Join(out.Err(), errOut.Err()) != nil:
		return kit.ExitInternal
	case len(findings) > 0:
		return kit.ExitViolation
	}

	return kit.ExitClean
}

// listed is the part of a package that go list -json reports and the check reads.
type listed struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Export     string
	DepOnly    bool
	Standard   bool
	Error      *struct{ Err string }
}

// capped is a buffer that fails a write beyond max bytes, and with it the child process.
type capped struct {
	buf bytes.Buffer
	max int
	err error
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.err = fmt.Errorf("more than %d bytes of output", c.max)

		return 0, c.err
	}

	return c.buf.Write(p)
}

// list returns the packages of ./... in root and their dependencies. Output beyond limit bytes is an error.
func list(ctx context.Context, root string, env []string, limit int) ([]listed, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout, stderr := capped{max: limit}, capped{max: limit}

	cmd := exec.CommandContext(ctx, "go", "list", "-e", "-export", "-deps",
		"-json=ImportPath,Dir,GoFiles,Export,DepOnly,Standard,Error", "./...")
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, &stdout, &stderr
	cmd.Env = append(os.Environ(), env...)

	if err := errors.Join(cmd.Run(), stdout.err, stderr.err); err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.buf.String()))
	}

	var pkgs []listed

	for dec := json.NewDecoder(&stdout.buf); dec.More(); {
		var p listed
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}

		pkgs = append(pkgs, p)
	}

	return pkgs, nil
}

// check returns the sorted findings and the number of packages checked. A package that does not load, parse or
// type-check is a finding. files are the non-test files of the module; the imports of those that no release platform
// builds are checked too.
func check(ctx context.Context, root string, env, files []string) ([]string, int, error) {
	policy, err := readPolicy(root)
	if err != nil {
		return nil, 0, err
	}
	var findings []string
	checked := 0
	built := map[string]bool{}
	for _, platform := range releasePlatforms() {
		goos, arch, _ := strings.Cut(platform, "/")
		targetEnv := append(slices.Clone(env), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0")
		found, count, err := checkTarget(ctx, root, targetEnv, policy, built)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", platform, err)
		}
		findings = append(findings, found...)
		checked += count
	}
	for _, file := range files {
		if !built[file] {
			found, err := checkUnbuilt(root, file, policy)
			if err != nil {
				return nil, 0, err
			}
			findings = append(findings, found...)
		}
	}
	slices.Sort(findings)
	return slices.Compact(findings), checked, nil
}

// checkUnbuilt checks the imports of a file that no release platform builds. It has no type information, so the
// comparisons are not checked, and a package counts as standard when its first path element has no dot, as in the go
// command. The pseudo-package "C" is not standard: the check cannot see what cgo code does.
func checkUnbuilt(root, file string, policy []string) ([]string, error) {
	fset := token.NewFileSet()

	f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return unparsed(root, file, err), nil
	}

	standards := map[string]bool{}

	for _, spec := range f.Imports {
		if path, err := strconv.Unquote(spec.Path.Value); err == nil {
			first, _, _ := strings.Cut(path, "/")
			standards[path] = path != "C" && !strings.Contains(first, ".")
		}
	}

	return checkImports(fset, root, f, policy, standards)
}

// checkTarget checks the packages that the platform of env builds, and adds their files to built.
func checkTarget(ctx context.Context, root string, env, policy []string, built map[string]bool) ([]string, int, error) {
	pkgs, err := list(ctx, root, env, maxOutput)
	if err != nil {
		return nil, 0, err
	}

	exports := map[string]string{}
	standards := map[string]bool{}

	for _, p := range pkgs {
		standards[p.ImportPath] = p.Standard
		if p.Export != "" {
			exports[p.ImportPath] = p.Export
		}
	}

	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}

		return os.Open(file)
	})

	var (
		findings []string
		checked  int
	)

	for _, p := range pkgs {
		if p.DepOnly || p.Standard {
			continue
		}

		found, err := checkPackage(fset, imp, root, p, policy, standards)
		if err != nil {
			return nil, 0, err
		}

		// go list reports a package that does not compile; the type-check must then have found the cause. When it
		// has not, the package is not taken as clean.
		if p.Error != nil && len(found) == 0 {
			cause := strings.Join(strings.Fields(p.Error.Err), " ") // one finding is one line
			found = []string{fmt.Sprintf("%s: SEC-6: the package does not load, so it cannot be checked: %s", p.ImportPath, cause)}
		}

		for _, name := range p.GoFiles {
			built[filepath.Join(p.Dir, name)] = true
		}

		findings = append(findings, found...)
		checked++
	}

	if checked == 0 {
		return nil, 0, errors.New("no package to check")
	}

	slices.Sort(findings)

	return findings, checked, nil
}

// located returns the line that reports msg at pos, with the file relative to root.
func located(root string, pos token.Position, msg string) string {
	name := pos.Filename
	if rel, err := filepath.Rel(root, name); err == nil {
		name = filepath.ToSlash(rel)
	}

	return fmt.Sprintf("%s:%d:%d: %s", name, pos.Line, pos.Column, msg)
}

// unparsed returns the finding for a file that does not parse, at the first syntax error.
func unparsed(root, file string, err error) []string {
	pos := token.Position{Filename: file, Line: 1, Column: 1}

	var list scanner.ErrorList
	if errors.As(err, &list) && len(list) > 0 {
		pos.Line, pos.Column = list[0].Pos.Line, list[0].Pos.Column
	}

	return []string{located(root, pos, "SEC-6: the package does not parse, so it cannot be checked")}
}

// checkImports checks the imports of f against the import rules of SEC-6.
func checkImports(fset *token.FileSet, root string, f *ast.File, policy []string, standards map[string]bool) ([]string, error) {
	var findings []string

	for _, spec := range f.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("invalid import: %w", err)
		}

		if path == "math/rand" || strings.HasPrefix(path, "math/rand/") {
			findings = append(findings, located(root, fset.Position(spec.Pos()), "SEC-6: randomness comes from crypto/rand"))
		} else if !allowedImport(path, policy, standards) {
			findings = append(findings, located(root, fset.Position(spec.Pos()), "SEC-6: import is outside the pinned library allow-list"))
		}
	}

	return findings, nil
}

func checkPackage(fset *token.FileSet, imp types.Importer, root string, p listed, policy []string, standards map[string]bool) ([]string, error) {
	files := make([]*ast.File, 0, len(p.GoFiles))

	for _, name := range p.GoFiles {
		file := filepath.Join(p.Dir, name)

		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return unparsed(root, file, err), nil
		}

		files = append(files, f)
	}

	var findings []string

	at := func(pos token.Pos, msg string) {
		findings = append(findings, located(root, fset.Position(pos), msg))
	}

	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: imp, Error: func(err error) {
		var terr types.Error
		if errors.As(err, &terr) {
			at(terr.Pos, "SEC-6: the package does not type-check, so its comparisons cannot be checked")
		}
	}}

	if _, err := conf.Check(p.ImportPath, fset, files, info); err != nil && len(findings) == 0 {
		return nil, fmt.Errorf("package %s does not type-check: %w", p.ImportPath, err)
	}

	for _, f := range files {
		found, err := checkImports(fset, root, f, policy, standards)
		if err != nil {
			return nil, err
		}

		findings = append(findings, found...)

		ast.Inspect(f, func(n ast.Node) bool {
			if what, name := comparison(info, n); name != "" {
				at(n.Pos(), "SEC-6: "+what+" on sign."+name+"; "+advice)
			}

			return true
		})
	}

	return findings, nil
}

// comparison returns the comparison that n makes in variable time and the protected type it compares, or "".
func comparison(info *types.Info, n ast.Node) (string, string) {
	switch n := n.(type) {
	case *ast.BinaryExpr:
		if (n.Op == token.EQL || n.Op == token.NEQ) && !info.Types[n.X].IsNil() && !info.Types[n.Y].IsNil() {
			return n.Op.String(), protected(info, n.X, n.Y)
		}
	case *ast.CallExpr:
		if sel, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok {
			if fn, ok := info.Uses[sel.Sel].(*types.Func); ok && slices.Contains(variableTime(), fn.FullName()) {
				return fn.FullName(), protected(info, n.Args...)
			}
		}
	}

	return "", ""
}

// protected returns the name of the protected type of the first expression that has one, also through a
// conversion such as string(token) or []byte(token), or "".
func protected(info *types.Info, exprs ...ast.Expr) string {
	for _, e := range exprs {
		e = ast.Unparen(e)

		if named, ok := types.Unalias(info.TypeOf(e)).(*types.Named); ok {
			obj := named.Obj()
			if obj.Pkg() != nil && obj.Pkg().Path() == signPath && slices.Contains(protectedTypes(), obj.Name()) {
				return obj.Name()
			}
		}

		if call, ok := e.(*ast.CallExpr); ok && len(call.Args) == 1 && info.Types[call.Fun].IsType() {
			if name := protected(info, call.Args[0]); name != "" {
				return name
			}
		}
	}

	return ""
}
