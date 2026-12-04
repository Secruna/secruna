// Package tokenstring is a negative control of SEC-6: values of the protected types converted and compared with ==
// or !=.
package tokenstring

import "github.com/secruna/secruna/pkg/sign"

// SameNonce compares two nonces in variable time.
func SameNonce(a, b sign.Nonce) bool { return string(a) == string(b) }

// OtherToken compares a token with an expected value in variable time.
func OtherToken(a sign.Token, want string) bool { return want != string(a) }
