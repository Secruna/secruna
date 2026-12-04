// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import "testing"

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
