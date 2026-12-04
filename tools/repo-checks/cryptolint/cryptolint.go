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
	signPath = "github.com/secruna/secruna/pkg/sign"
	timeout  = 10 * time.Minute // for go list over a module
	advice   = "compare with hmac.Equal, subtle.ConstantTimeCompare or the Equal method"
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

	if err == nil {
		err = observeTree(root)
	}

	if err == nil {
		var findings []string

		var checked int

		findings, checked, err = check(ctx, root, env)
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

func list(ctx context.Context, root string, env []string) ([]listed, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, "go", "list", "-e", "-export", "-deps",
		"-json=ImportPath,Dir,GoFiles,Export,DepOnly,Standard,Error", "./...")
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, &stdout, &stderr
	cmd.Env = append(os.Environ(), env...)

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	var pkgs []listed

	for dec := json.NewDecoder(&stdout); dec.More(); {
		var p listed
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}

		pkgs = append(pkgs, p)
	}

	return pkgs, nil
}

// check returns the sorted findings and the number of packages checked. A package that go list cannot load is an
// error; a package that does not type-check is a finding.
func check(ctx context.Context, root string, env []string) ([]string, int, error) {
	policy, err := readPolicy(root)
	if err != nil {
		return nil, 0, err
	}
	var findings []string
	checked := 0
	for _, platform := range releasePlatforms() {
		goos, arch, _ := strings.Cut(platform, "/")
		targetEnv := append(slices.Clone(env), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0")
		found, count, err := checkTarget(ctx, root, targetEnv, policy)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", platform, err)
		}
		findings = append(findings, found...)
		checked += count
	}
	slices.Sort(findings)
	return slices.Compact(findings), checked, nil
}

func checkTarget(ctx context.Context, root string, env []string, policy []string) ([]string, int, error) {
	pkgs, err := list(ctx, root, env)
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
			return nil, 0, fmt.Errorf("package %s does not load: %s", p.ImportPath, p.Error.Err)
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

func checkPackage(fset *token.FileSet, imp types.Importer, root string, p listed, policy []string, standards map[string]bool) ([]string, error) {
	files := make([]*ast.File, 0, len(p.GoFiles))

	for _, name := range p.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("package %s does not parse: %w", p.ImportPath, err)
		}

		files = append(files, f)
	}

	var findings []string

	at := func(pos token.Pos, msg string) {
		position := fset.Position(pos)

		name := position.Filename
		if rel, err := filepath.Rel(root, name); err == nil {
			name = filepath.ToSlash(rel)
		}

		findings = append(findings, fmt.Sprintf("%s:%d:%d: %s", name, position.Line, position.Column, msg))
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
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("invalid import: %w", err)
			}
			if path == "math/rand" || strings.HasPrefix(path, "math/rand/") {
				at(spec.Pos(), "SEC-6: randomness comes from crypto/rand")
			} else if !allowedImport(path, policy, standards) {
				at(spec.Pos(), "SEC-6: import is outside the pinned library allow-list")
			}
		}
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
