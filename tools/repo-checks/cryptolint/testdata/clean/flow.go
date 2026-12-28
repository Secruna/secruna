package clean

import (
	"bytes"
	"crypto/subtle"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/sign"
)

// SamePublic compares values that are not secret, through a function value and a helper.
func SamePublic(a, b []byte) bool {
	same := bytes.Equal

	return same(a, b) && slices.Equal(a, b) && samePublic(a, b)
}

func samePublic(a, b []byte) bool { return strings.EqualFold(string(a), string(b)) }

// SameThroughHelper compares two tokens in a helper that is constant time.
func SameThroughHelper(a, b sign.Token) bool { return constantTime("token", string(a), string(b)) }

// constantTime compares the label, which is not secret, and checks that a value is present.
func constantTime(label, a, b string) bool {
	if label != "token" || a == "" || b == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Given reports whether a token is given; a nil case leaks nothing.
func Given(t sign.Token) bool {
	switch t {
	case nil:
		return false
	default:
		return len(t) > 0
	}
}
