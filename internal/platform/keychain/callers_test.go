// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// This structure test belongs at tools/repo-checks/keychain_callers_test.go, a governance path; it sits here
// until it is moved there.
//
// The device private key is loaded only by secruna sync, the approver path of the hook, doctor check 9, logout and
// an explicit secruna scan --upload (guard-runtime §14.2, §14.8, SEC-35). Load takes a purpose; each purpose is allowed only in the package that
// implements that caller, and no other package may name keychain.Load at all.

const (
	moduleRoot     = "../../.."
	keychainImport = "github.com/secruna/secruna/" + component
	component      = "internal/platform/keychain"
)

// keychainCallers maps each file or package directory that may call keychain.Load to the purposes it may pass.
// internal/cli holds every command, so only the files of sync and of login and logout are named there; doctor
// check 9 is internal/guard/doctor; the hook's approver path reaches Control through internal/controlclient.
// A test file may pass the purposes of the non-test files of its directory.
func keychainCallers() map[string][]string {
	return map[string][]string{
		"internal/cli/sync.go":  {"PurposeSync"},
		"internal/cli/login.go": {"PurposeSync", "PurposeLogout"},
		// secruna scan --upload signs POST /v1/device/scans (guard-runtime §14.8); no other file may pass this purpose
		"internal/cli/scan_upload.go": {"PurposeScanUpload"},
		// check 9 of guard doctor (guard-runtime §13.2) signs the membership probe with the device key
		"internal/cli/guard_doctor.go": {"PurposeDoctor"},
		"internal/guard/doctor":        {"PurposeDoctor"},
		"internal/controlclient":       {"PurposeApprover"},
	}
}

// noImport is the package directory of the local decision path that must not import the key store at all, tests
// included (SEC-35).
const noImport = "internal/guard/hook"

// allowedPurposes returns the purposes the file name may pass to keychain.Load.
func allowedPurposes(name string) []string {
	callers, dir := keychainCallers(), path.Dir(name)
	if p, ok := callers[dir]; ok {
		return p
	}
	if !strings.HasSuffix(name, "_test.go") {
		return callers[name]
	}
	var out []string
	for file, p := range callers {
		if path.Dir(file) == dir {
			out = append(out, p...)
		}
	}
	return out
}

// loadViolations walks the Go files of the root module (testdata excluded, tests included) and returns one line
// per import of the key store on the local decision path and per use of keychain.Load outside keychainCallers, or
// with a purpose that is not a constant allowed there.
func loadViolations(fsys fs.FS) ([]string, error) {
	var out []string
	skip := []string{".cache", ".git", "bin", "dist", "testdata", "node_modules"}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && slices.Contains(skip, d.Name()):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(name, ".go") || path.Dir(name) == component:
			return nil
		}
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		out = append(out, fileViolations(name, file)...)
		return nil
	})
	return out, err
}

func fileViolations(name string, file *ast.File) []string {
	var out []string
	allowed := allowedPurposes(name)
	for _, imp := range file.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != keychainImport {
			continue
		}
		if path.Dir(name) == noImport {
			out = append(out, name+": the local decision path imports the key store")
			continue
		}
		alias := "keychain"
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "." {
			out = append(out, name+": dot import of the key store")
			continue
		}
		calls := map[*ast.SelectorExpr]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && isLoad(call.Fun, alias) {
				calls[call.Fun.(*ast.SelectorExpr)] = true //nolint:forcetypeassert // isLoad checked the type
				if len(call.Args) < 2 || !slices.Contains(allowed, purposeName(call.Args[1], alias)) {
					out = append(out, name+": keychain.Load with a purpose not allowed in "+path.Dir(name))
				}
			}
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && isLoad(sel, alias) && !calls[sel] {
				out = append(out, name+": keychain.Load used as a value")
			}
			return true
		})
	}
	return out
}

func isLoad(e ast.Expr, alias string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Load" {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == alias
}

func purposeName(e ast.Expr, alias string) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if x, ok := sel.X.(*ast.Ident); !ok || x.Name != alias {
		return ""
	}
	return sel.Sel.Name
}

// TestLoadSignature keeps the caller check meaningful: Load is a package-level function whose second parameter is a
// Purpose, and every allowed purpose is a constant of the package.
func TestLoadSignature(t *testing.T) {
	t.Parallel()
	fsys := os.DirFS(".")
	names, err := fs.Glob(fsys, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	var load *ast.FuncDecl
	consts := map[string]bool{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.Name == "Load" && d.Recv == nil {
					load = d
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok && d.Tok == token.CONST {
						for _, id := range v.Names {
							consts[id.Name] = true
						}
					}
				}
			}
		}
	}
	if load == nil {
		t.Fatal("the package has no package-level func Load")
	}
	var types []string
	for _, f := range load.Type.Params.List {
		id, _ := f.Type.(*ast.Ident)
		for range max(1, len(f.Names)) {
			if id != nil {
				types = append(types, id.Name)
			} else {
				types = append(types, "")
			}
		}
	}
	if len(types) < 2 || types[1] != "Purpose" {
		t.Fatalf("Load parameters %v: the second must be Purpose", types)
	}
	for dir, purposes := range keychainCallers() {
		for _, p := range purposes {
			if !consts[p] {
				t.Errorf("%s: %s is not a constant of the package", dir, p)
			}
		}
	}
}

// TestLoadCallers is acceptance criterion 3 over the module as it is.
func TestLoadCallers(t *testing.T) {
	t.Parallel()
	got, err := loadViolations(os.DirFS(moduleRoot))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range got {
		t.Error(line)
	}
}

func TestLoadCallersNegativeControl(t *testing.T) {
	t.Parallel()
	file := func(pkg, body string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte("package " + pkg + "\n\nimport kc \"" + keychainImport + "\"\n\n" + body + "\n")}
	}
	allowed := fstest.MapFS{
		"internal/cli/sync.go":              file("cli", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }"),
		"internal/cli/login.go":             file("cli", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}); kc.Load(nil, kc.PurposeLogout, kc.Options{}) }"),
		"internal/cli/login_test.go":        file("cli", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }"),
		"internal/cli/scan_upload.go":       file("cli", "func f() { kc.Load(nil, kc.PurposeScanUpload, kc.Options{}) }"),
		"internal/guard/doctor/check.go":    file("doctor", "func f() { kc.Load(nil, kc.PurposeDoctor, kc.Options{}) }"),
		"internal/guard/doctor/check9.go":   file("doctor", "func f() { kc.Load(nil, kc.PurposeDoctor, kc.Options{}) }"),
		"internal/controlclient/ask.go":     file("controlclient", "func f() { kc.Load(nil, kc.PurposeApprover, kc.Options{}) }"),
		"internal/scan/store.go":            file("scan", "func f() { kc.Store(nil, kc.Options{}, nil) }"),
		"internal/scan/store_test.go":       file("scan", "func f() { kc.Delete(nil, kc.Options{}) }"),
		"internal/guard/hookstate/x.go":     file("hookstate", "func f() { kc.Store(nil, kc.Options{}, nil) }"),
		"internal/platform/keychain/k.go":   file("keychain", "func f() { Load(nil, PurposeSync, Options{}) }"),
		"internal/guard/hook/no_import.go":  {Data: []byte("package hook\n\nfunc f() {}\n")},
		"internal/guard/hook/comment.go":    {Data: []byte("package hook\n\n// keychain.Load is not called here.\nfunc f() {}\n")},
		"internal/guard/hook/other_test.go": {Data: []byte("package hook\n\nimport \"testing\"\n\nfunc TestX(*testing.T) {}\n")},
	}
	if got, err := loadViolations(allowed); err != nil || len(got) != 0 {
		t.Fatalf("allowed callers reported: %v %v", got, err)
	}
	for name, fsys := range map[string]fstest.MapFS{
		"hook package":     {"internal/guard/hook/ask.go": file("hook", "func f() { kc.Load(nil, kc.PurposeApprover, kc.Options{}) }")},
		"hook import":      {"internal/guard/hook/ask.go": file("hook", "func f() { kc.Store(nil, kc.Options{}, nil) }")},
		"hook test":        {"internal/guard/hook/x_test.go": file("hook", "func f() { kc.Delete(nil, kc.Options{}) }")},
		"hook blank":       {"internal/guard/hook/x.go": {Data: []byte("package hook\n\nimport _ \"" + keychainImport + "\"\n")}},
		"hook scan upload": {"internal/guard/hook/pipeline.go": file("hook", "func f() { kc.Load(nil, kc.PurposeScanUpload, kc.Options{}) }")},
		"scan file upload": {"internal/cli/scan.go": file("cli", "func f() { kc.Load(nil, kc.PurposeScanUpload, kc.Options{}) }")},
		"sync upload":      {"internal/cli/sync.go": file("cli", "func f() { kc.Load(nil, kc.PurposeScanUpload, kc.Options{}) }")},
		"client upload":    {"internal/controlclient/scan.go": file("controlclient", "func f() { kc.Load(nil, kc.PurposeScanUpload, kc.Options{}) }")},
		"upload as sync":   {"internal/cli/scan_upload.go": file("cli", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"other cli file":   {"internal/cli/guard_explain.go": file("cli", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"other test file":  {"internal/scan/x_test.go": file("scan", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"client sync":      {"internal/controlclient/ask.go": file("controlclient", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"sync logout":      {"internal/cli/sync.go": file("cli", "func f() { kc.Load(nil, kc.PurposeLogout, kc.Options{}) }")},
		"other package":    {"internal/scan/x.go": file("scan", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"wrong purpose":    {"internal/guard/doctor/check.go": file("doctor", "func f() { kc.Load(nil, kc.PurposeSync, kc.Options{}) }")},
		"variable":         {"internal/cli/sync.go": file("cli", "func f(p kc.Purpose) { kc.Load(nil, p, kc.Options{}) }")},
		"function value":   {"internal/scan/x.go": file("scan", "var g = kc.Load")},
		"nested value":     {"internal/cli/sync.go": file("cli", "func f() { kc.Load(nil, kc.PurposeSync, h(kc.Load)) }")},
		"missing purpose":  {"internal/cli/sync.go": file("cli", "func f() { kc.Load() }")},
		"default alias": {"internal/scan/y.go": {Data: []byte("package scan\n\nimport \"" + keychainImport +
			"\"\n\nfunc f() { keychain.Load(nil, keychain.PurposeSync, keychain.Options{}) }\n")}},
		"dot import": {"internal/cli/z.go": {Data: []byte("package cli\n\nimport . \"" + keychainImport +
			"\"\n\nfunc f() { Load(nil, PurposeSync, Options{}) }\n")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := loadViolations(fsys); err != nil || len(got) == 0 {
				t.Fatalf("not reported: %v", err)
			}
		})
	}
}
