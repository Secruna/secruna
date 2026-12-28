// Package tokenflow is a negative control of SEC-6: variable-time comparisons that see a protected value through
// another library function, a switch, a variable, a function value or a helper.
package tokenflow

import (
	"bytes"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/fixture/tokenhelper"
	"github.com/secruna/secruna/pkg/sign"
)

// Slices compares two tokens with the generic function.
func Slices(a, b sign.Token) bool { return slices.Equal(a, b) }

// Instantiated compares two tokens with an explicit instance of the generic function.
func Instantiated(a, b sign.Token) bool { return slices.Equal[sign.Token](a, b) }

// Ordered compares two tokens as strings.
func Ordered(a, b sign.Token) bool { return strings.Compare(string(a), string(b)) == 0 }

// Folded compares two tokens as strings without case.
func Folded(a, b sign.Token) bool { return strings.EqualFold(string(a), string(b)) }

// Tagged compares a token in the tag of a switch.
func Tagged(a sign.Token, want string) bool {
	switch string(a) {
	case want:
		return true
	}

	return false
}

// Cased compares a nonce in a case of a switch.
func Cased(a sign.Nonce, want string) bool {
	switch want {
	case string(a):
		return true
	}

	return false
}

// Value compares two tokens through a function value.
func Value(a, b sign.Token) bool {
	f := bytes.Equal

	return f(a, b)
}

// Literal compares two tokens through a function literal.
func Literal(a, b sign.Token) bool {
	same := func(x, y []byte) bool { return string(x) == string(y) }

	return same(a, b)
}

// Variable compares a token that a variable holds as a string.
func Variable(a sign.Token, want string) bool {
	s := string(a)

	return s == want
}

// Declared compares a MAC that a declared variable holds as bytes.
func Declared(a sign.MAC, want []byte) bool {
	var raw []byte = a

	return bytes.Equal(raw[:], want)
}

// Prefixed compares a token inside a longer string.
func Prefixed(a sign.Token, header string) bool { return header == "Bearer "+string(a) }

// Outer passes two tokens to a helper that calls another helper, declared after its caller.
func Outer(a, b sign.Token) bool { return outer(a, b) }

func outer(a, b []byte) bool { return inner(a, b) }

func inner(a, b []byte) bool { return bytes.Equal(a, b) }

// Imported passes a MAC to a helper of another package.
func Imported(a sign.MAC, want []byte) bool { return tokenhelper.Same(want, a) }

// Method passes a nonce to a method of another package.
func Method(a sign.Nonce) bool { return tokenhelper.Set{}.Has("", string(a)) }

// Generic passes two MACs to a generic helper of another package.
func Generic(a, b sign.MAC) bool { return tokenhelper.SameAny(a, b) }

// Variadic passes a token to the variadic parameter of a helper of another package.
func Variadic(a sign.Token, want string) bool { return tokenhelper.Any(want, "", string(a)) }
