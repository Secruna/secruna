// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cryptolint

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
)

// variableTime are the library functions that compare their arguments in variable time.
func variableTime() []string {
	return []string{
		"bytes.Compare", "bytes.Equal", "bytes.EqualFold", "cmp.Compare", "reflect.DeepEqual", "slices.Compare",
		"slices.CompareFunc", "slices.Equal", "slices.EqualFunc", "strings.Compare", "strings.EqualFold",
	}
}

// source is where the value of an expression comes from: a protected type (typ), a parameter of a function (fn and
// index), or a function itself (fn, and index funcValue).
type source struct {
	typ   string
	fn    string
	index int
}

const funcValue = -1

// flow follows the values of one package through conversions, variables and calls. It is flow-insensitive: a variable
// has every source that is assigned to it anywhere.
type flow struct {
	path     string // the import path of the package
	fset     *token.FileSet
	info     *types.Info
	sources  map[*types.Var][]source
	compared map[source]bool // the parameters compared in variable time, also of the packages checked before
	changed  bool
	report   func(pos token.Pos, what, name string)
}

// run calls report for each variable-time comparison of a protected value in files. The facts about variables and
// parameters only grow, so the passes end; the findings are those of the last pass, which has every fact.
func (f *flow) run(files []*ast.File, report func(pos token.Pos, what, name string)) {
	type found struct {
		pos        token.Pos
		what, name string
	}

	var findings []found

	f.report = func(pos token.Pos, what, name string) { findings = append(findings, found{pos, what, name}) }

	for f.changed = true; f.changed; {
		f.changed, findings = false, nil

		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				f.visit(n)

				return true
			})
		}
	}

	for _, r := range findings {
		report(r.pos, r.what, r.name)
	}
}

func (f *flow) visit(n ast.Node) {
	switch n := n.(type) {
	case *ast.FuncDecl:
		if fn, ok := f.info.Defs[n.Name].(*types.Func); ok {
			f.params(fn.FullName(), fn.Signature())
		}
	case *ast.FuncLit:
		if sig, ok := f.info.TypeOf(n).(*types.Signature); ok {
			f.params(f.literal(n), sig)
		}
	case *ast.AssignStmt:
		if len(n.Lhs) == len(n.Rhs) {
			for i, lhs := range n.Lhs {
				f.assign(lhs, n.Rhs[i])
			}
		}
	case *ast.ValueSpec:
		if len(n.Names) == len(n.Values) {
			for i, name := range n.Names {
				f.assign(name, n.Values[i])
			}
		}
	case *ast.RangeStmt:
		if n.Value != nil {
			f.assign(n.Value, n.X)
		}
	case *ast.BinaryExpr:
		if n.Op == token.EQL || n.Op == token.NEQ {
			f.equality(n.Pos(), n.Op.String(), n.X, n.Y)
		}
	case *ast.SwitchStmt:
		if n.Tag != nil {
			f.switchCases(n)
		}
	case *ast.CallExpr:
		f.call(n)
	}
}

// literal returns the name of a function literal.
func (f *flow) literal(lit *ast.FuncLit) string {
	pos := f.fset.Position(lit.Pos())

	return fmt.Sprintf("the function literal at %s/%s:%d:%d", f.path, filepath.Base(pos.Filename), pos.Line, pos.Column)
}

// params records the parameters of the function fn as sources.
func (f *flow) params(fn string, sig *types.Signature) {
	for i := range sig.Params().Len() {
		f.add(sig.Params().At(i), source{fn: fn, index: i})
	}
}

func (f *flow) add(v *types.Var, s source) {
	if !slices.Contains(f.sources[v], s) {
		f.sources[v] = append(f.sources[v], s)
		f.changed = true
	}
}

// assign records that the variable lhs may hold rhs or, in a range clause, an element of rhs. A single byte or
// another number is not followed.
func (f *flow) assign(lhs, rhs ast.Expr) {
	id, ok := ast.Unparen(lhs).(*ast.Ident)
	if !ok {
		return
	}

	v, ok := f.info.ObjectOf(id).(*types.Var)
	if !ok {
		return
	}

	if basic, ok := v.Type().Underlying().(*types.Basic); ok && basic.Info()&types.IsString == 0 {
		return
	}

	for _, s := range f.of(rhs) {
		f.add(v, s)
	}
}

// equality checks x == y. A comparison with nil or, for a parameter, with the empty string only tells whether a value
// is present.
func (f *flow) equality(pos token.Pos, what string, x, y ast.Expr) {
	if f.info.Types[x].IsNil() || f.info.Types[y].IsNil() {
		return
	}

	f.compare(pos, what, f.isEmpty(x) || f.isEmpty(y), x, y)
}

func (f *flow) isEmpty(e ast.Expr) bool {
	v := f.info.Types[e].Value

	return v != nil && v.Kind() == constant.String && constant.StringVal(v) == ""
}

func (f *flow) switchCases(n *ast.SwitchStmt) {
	for _, stmt := range n.Body.List {
		if clause, ok := stmt.(*ast.CaseClause); ok {
			for _, e := range clause.List {
				f.equality(n.Pos(), "switch", n.Tag, e)
			}
		}
	}
}

// call checks the arguments of a call of a function that compares them in variable time.
func (f *flow) call(n *ast.CallExpr) {
	if f.info.Types[n.Fun].IsType() {
		return
	}

	for _, s := range f.of(n.Fun) {
		if s.typ != "" || s.index != funcValue {
			continue
		}

		if slices.Contains(variableTime(), s.fn) {
			f.compare(n.Pos(), s.fn, false, n.Args...)

			continue
		}

		sig, ok := f.info.TypeOf(n.Fun).Underlying().(*types.Signature)
		if !ok {
			continue
		}

		for i, arg := range n.Args {
			// The last parameter of a variadic function takes every further argument.
			if f.compared[source{fn: s.fn, index: min(i, sig.Params().Len()-1)}] {
				f.compare(n.Pos(), s.fn+", which compares in variable time,", false, arg)
			}
		}
	}
}

// compare reports the first protected type that a variable-time comparison sees and, unless presence is set, records
// the parameters that it sees.
func (f *flow) compare(pos token.Pos, what string, presence bool, exprs ...ast.Expr) {
	reported := false

	for _, e := range exprs {
		for _, s := range f.of(e) {
			switch {
			case s.typ != "" && !reported:
				f.report(pos, what, s.typ)

				reported = true
			case s.typ == "" && s.index != funcValue && !presence && !f.compared[s]:
				f.compared[s] = true
				f.changed = true
			}
		}
	}
}

// of returns the sources of e, also through a conversion such as string(token), a slice and a concatenation.
func (f *flow) of(e ast.Expr) []source {
	e = ast.Unparen(e)

	if name := protected(f.info.TypeOf(e)); name != "" {
		return []source{{typ: name}}
	}

	switch e := e.(type) {
	case *ast.Ident:
		return f.object(f.info.ObjectOf(e))
	case *ast.SelectorExpr:
		return f.object(f.info.ObjectOf(e.Sel))
	case *ast.FuncLit:
		return []source{{fn: f.literal(e), index: funcValue}}
	case *ast.IndexExpr: // an instance of a generic function
		if _, ok := f.info.TypeOf(e.X).(*types.Signature); ok {
			return f.of(e.X)
		}
	case *ast.IndexListExpr:
		return f.of(e.X)
	case *ast.SliceExpr:
		return f.of(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return slices.Concat(f.of(e.X), f.of(e.Y))
		}
	case *ast.CallExpr:
		if len(e.Args) == 1 && f.info.Types[e.Fun].IsType() {
			return f.of(e.Args[0])
		}
	}

	return nil
}

func (f *flow) object(obj types.Object) []source {
	switch obj := obj.(type) {
	case *types.Func:
		return []source{{fn: obj.Origin().FullName(), index: funcValue}}
	case *types.Var:
		return f.sources[obj]
	}

	return nil
}

// protected returns the name of the protected type t, or "".
func protected(t types.Type) string {
	if named, ok := types.Unalias(t).(*types.Named); ok {
		obj := named.Obj()
		if obj.Pkg() != nil && obj.Pkg().Path() == signPath && slices.Contains(protectedTypes(), obj.Name()) {
			return obj.Name()
		}
	}

	return ""
}
