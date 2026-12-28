// Package tokenhelper has helpers that compare their parameters in variable time. They have no finding themselves:
// the control tokenflow passes protected values to them.
package tokenhelper

import "bytes"

// Same compares a and b in variable time.
func Same(a, b []byte) bool { return bytes.Equal(a, b) }

// SameAny compares a and b in variable time.
func SameAny[T ~[]byte](a, b T) bool { return string(a) == string(b) }

// Any compares want with every value in variable time.
func Any(want string, values ...string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}

	return false
}

// Set is a set of names.
type Set struct{ name string }

// Has compares name with the name of the set in variable time; label is not compared.
func (s Set) Has(label, name string) bool { return label == "" && name == s.name }
