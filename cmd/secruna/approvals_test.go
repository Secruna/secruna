// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestMainHandsTheHookTheApproverRoute is the structure check of the approver route: main must
// pass cli.HookApprovals to hook.MainWith. With hook.Main, or a nil factory, every approver-routed Ask
// of the shipped binary would be "unreachable" whether Control is up or not.
func TestMainHandsTheHookTheApproverRoute(t *testing.T) {
	t.Parallel()

	if got := mainHookCall(t, "main.go"); got != "MainWith:cli.HookApprovals" {
		t.Fatalf("main calls the hook as %q, want hook.MainWith with cli.HookApprovals as its last argument", got)
	}
}

// TestMainHookCallCatchesAMissingFactory is the negative control of the structure check: a main
// that calls hook.Main, or hook.MainWith with nil, is reported.
func TestMainHookCallCatchesAMissingFactory(t *testing.T) {
	t.Parallel()

	for name, src := range map[string]string{
		"hook.Main":       "package main\nfunc main() { hook.Main(nil, nil, \"\") }\n",
		"nil factory":     "package main\nfunc main() { hook.MainWith(nil, nil, \"\", nil) }\n",
		"no hook at all":  "package main\nfunc main() {}\n",
		"other factory":   "package main\nfunc main() { hook.MainWith(nil, nil, \"\", other.HookApprovals) }\n",
		"factory as call": "package main\nfunc main() { hook.MainWith(nil, nil, \"\", cli.HookApprovals()) }\n",
		"bare name":       "package main\nfunc main() { hook.MainWith(nil, nil, \"\", HookApprovals) }\n",
	} {
		file, err := parser.ParseFile(token.NewFileSet(), name+".go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if got := hookCallOf(file); got == "MainWith:cli.HookApprovals" {
			t.Errorf("%s: reported as wired (%q)", name, got)
		}
	}
}

func mainHookCall(t *testing.T, name string) string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}

	return hookCallOf(file)
}

// hookCallOf returns "<function>:<last argument>" of the call to package hook in func main, or "".
func hookCallOf(file *ast.File) string {
	var got string

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			continue
		}

		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}

			if pkg, isIdent := sel.X.(*ast.Ident); !isIdent || pkg.Name != "hook" {
				return true
			}

			last := ""
			if len(call.Args) > 0 {
				switch arg := call.Args[len(call.Args)-1].(type) {
				case *ast.Ident:
					last = arg.Name
				case *ast.SelectorExpr:
					if pkg, ok := arg.X.(*ast.Ident); ok {
						last = pkg.Name + "." + arg.Sel.Name
					}
				}
			}

			got = sel.Sel.Name + ":" + last

			return false
		})
	}

	return got
}
