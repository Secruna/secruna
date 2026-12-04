// Package clean is the false-positive control of the SEC-6 rules: constant-time comparisons, crypto/rand, a nil
// check and a length check on the protected types, and math/rand in a test file.
package clean

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"

	"github.com/secruna/secruna/pkg/sign"
)

// SameMAC compares two MACs in constant time.
func SameMAC(a, b sign.MAC) bool { return hmac.Equal(a, b) }

// SameToken compares two tokens in constant time.
func SameToken(a, b sign.Token) bool { return a.Equal(b) }

// SameNonce compares two nonces in constant time.
func SameNonce(a, b sign.Nonce) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Absent reports whether no token is given; a nil check leaks nothing.
func Absent(t sign.Token) bool { return t == nil }

// SameLength compares the lengths, which are not secret.
func SameLength(a, b sign.Token) bool { return len(a) == len(b) }

// Fresh returns a nonce from crypto/rand.
func Fresh() sign.Nonce {
	n := make(sign.Nonce, 16)
	_, _ = rand.Read(n) // crypto/rand.Read never returns an error (Go 1.24)

	return n
}
