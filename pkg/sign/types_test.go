// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"testing"
)

// equalCases are the comparisons of SEC-6: equal values, values of the same length that differ in one byte, values
// of the wrong length (a prefix, an extension, a shorter and a longer value), and absent values. An absent (nil or
// empty) value equals nothing, not even another absent value: an absent token never matches an absent expectation.
func equalCases() []struct {
	name string
	a, b []byte
	want bool
} {
	return []struct {
		name string
		a, b []byte
		want bool
	}{
		{"equal", []byte("0123456789abcdef"), []byte("0123456789abcdef"), true},
		{"one byte differs", []byte("0123456789abcdef"), []byte("0123456789abcdeF"), false},
		{"first byte differs", []byte("0123456789abcdef"), []byte("1123456789abcdef"), false},
		{"wrong length: prefix", []byte("0123456789abcdef"), []byte("0123456789abcde"), false},
		{"wrong length: extension", []byte("0123456789abcdef"), []byte("0123456789abcdef0"), false},
		{"wrong length: shorter first", []byte("01"), []byte("0123456789abcdef"), false},
		{"wrong length: one byte against many", []byte{0}, make([]byte, 64), false},
		{"wrong length: empty against value", []byte{}, []byte("0123456789abcdef"), false},
		{"wrong length: value against nil", []byte("0123456789abcdef"), nil, false},
		{"both nil", nil, nil, false},
		{"both empty", []byte{}, []byte{}, false},
		{"nil against empty", nil, []byte{}, false},
	}
}

// TestTokenEqualIsConstantTimeAndFailsClosed checks the results of Token.Equal (acceptance criterion 3); that the
// comparison takes constant time is checked on the source by TestEqualComparesOnlyInConstantTime.
func TestTokenEqualIsConstantTimeAndFailsClosed(t *testing.T) {
	t.Parallel()

	for _, c := range equalCases() {
		for _, swap := range []bool{false, true} {
			a, b := c.a, c.b
			if swap {
				a, b = b, a
			}

			if got := Token(a).Equal(Token(b)); got != c.want {
				t.Errorf("%s (swapped %v): Token.Equal = %v, want %v", c.name, swap, got, c.want)
			}
		}
	}
}

// TestNonceEqualIsConstantTimeAndFailsClosed checks the results of Nonce.Equal (acceptance criterion 3); that the
// comparison takes constant time is checked on the source by TestEqualComparesOnlyInConstantTime.
func TestNonceEqualIsConstantTimeAndFailsClosed(t *testing.T) {
	t.Parallel()

	for _, c := range equalCases() {
		for _, swap := range []bool{false, true} {
			a, b := c.a, c.b
			if swap {
				a, b = b, a
			}

			if got := Nonce(a).Equal(Nonce(b)); got != c.want {
				t.Errorf("%s (swapped %v): Nonce.Equal = %v, want %v", c.name, swap, got, c.want)
			}
		}
	}
}

// TestMACEqualIsConstantTimeAndFailsClosed checks the results of MAC.Equal (acceptance criterion 3); that the
// comparison takes constant time is checked on the source by TestEqualComparesOnlyInConstantTime.
func TestMACEqualIsConstantTimeAndFailsClosed(t *testing.T) {
	t.Parallel()

	for _, c := range equalCases() {
		for _, swap := range []bool{false, true} {
			a, b := c.a, c.b
			if swap {
				a, b = b, a
			}

			if got := MAC(a).Equal(MAC(b)); got != c.want {
				t.Errorf("%s (swapped %v): MAC.Equal = %v, want %v", c.name, swap, got, c.want)
			}
		}
	}
}

// TestEqualDoesNotAliasOrChange checks that a comparison leaves both values as they were.
func TestEqualDoesNotAliasOrChange(t *testing.T) {
	t.Parallel()

	a, b := Token("0123456789abcdef"), Token("0123456789abcdeF")
	if a.Equal(b) || string(a) != "0123456789abcdef" || string(b) != "0123456789abcdeF" {
		t.Errorf("Equal changed its operands or matched different values: %q %q", a, b)
	}
}

// TestProtectedTypesAreNotComparable pins the rule that == on two values of a protected type does not compile (the
// make-lint negative control tokeneq relies on it): a protected type changed to a string or an array would make ==
// compile and compare in variable time.
func TestProtectedTypesAreNotComparable(t *testing.T) {
	t.Parallel()

	for _, typ := range []reflect.Type{reflect.TypeFor[Token](), reflect.TypeFor[Nonce](), reflect.TypeFor[MAC]()} {
		if typ.Comparable() {
			t.Errorf("%s is comparable with ==", typ)
		}
	}
}

// TestEqualComparesOnlyInConstantTime checks the source of types.go (SEC-6): each Equal method returns equal(x, y),
// and equal calls only len and subtle.ConstantTimeCompare, compares only call results with constants, and calls
// subtle.ConstantTimeCompare(a, b) on its two parameters. A rewrite with bytes.Equal, a conversion, a loop over the
// bytes or an early return on the first differing byte fails.
func TestEqualComparesOnlyInConstantTime(t *testing.T) {
	t.Parallel()

	f, err := parser.ParseFile(token.NewFileSet(), "types.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	var methods []string

	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}

		switch {
		case fn.Name.Name == "Equal" && fn.Recv != nil:
			recv := receiver(fn.Recv)
			methods = append(methods, recv)

			if !returnsEqualCall(fn) {
				t.Errorf("%s.Equal does not return equal(x, y)", recv)
			}
		case fn.Name.Name == "equal" && fn.Recv == nil:
			checkEqual(t, fn)
		default:
			t.Errorf("unexpected function %s in types.go", fn.Name.Name)
		}
	}

	if slices.Sort(methods); !slices.Equal(methods, []string{"MAC", "Nonce", "Token"}) {
		t.Errorf("Equal methods on %v, want MAC, Nonce, Token", methods)
	}
}

// receiver returns the name of the receiver type of a method, or "?".
func receiver(fields *ast.FieldList) string {
	if len(fields.List) == 1 {
		if id, ok := fields.List[0].Type.(*ast.Ident); ok {
			return id.Name
		}
	}

	return "?"
}

// returnsEqualCall reports whether the body of fn is the one statement return equal(x, y).
func returnsEqualCall(fn *ast.FuncDecl) bool {
	if len(fn.Body.List) != 1 {
		return false
	}

	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}

	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}

	id, ok := call.Fun.(*ast.Ident)

	return ok && id.Name == "equal"
}

// callName returns the name of the function that call calls, such as len or subtle.ConstantTimeCompare, or "?".
func callName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		if pkg, ok := fun.X.(*ast.Ident); ok {
			return pkg.Name + "." + fun.Sel.Name
		}
	}

	return "?"
}

// checkEqual reports every construct of the body of equal that is not a length check or a constant-time compare.
func checkEqual(t *testing.T, fn *ast.FuncDecl) {
	t.Helper()

	constantTime := false

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			switch name := callName(n); name {
			case "len":
			case "subtle.ConstantTimeCompare":
				if len(n.Args) != 2 {
					break
				}

				a, aok := n.Args[0].(*ast.Ident)
				b, bok := n.Args[1].(*ast.Ident)
				constantTime = constantTime || aok && bok && a.Name == "a" && b.Name == "b"
			default:
				t.Errorf("equal calls %s; only len and subtle.ConstantTimeCompare are allowed", name)
			}
		case *ast.BinaryExpr:
			_, call := n.X.(*ast.CallExpr)
			_, lit := n.Y.(*ast.BasicLit)

			if (n.Op == token.EQL || n.Op == token.NEQ) && (!call || !lit) {
				t.Errorf("equal compares %T %s %T; only a call result with a constant is allowed", n.X, n.Op, n.Y)
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.IndexExpr, *ast.SliceExpr:
			t.Errorf("equal reads the bytes itself (%T)", n)
		}

		return true
	})

	if !constantTime {
		t.Error("equal does not call subtle.ConstantTimeCompare(a, b)")
	}
}
