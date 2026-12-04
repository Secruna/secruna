// Package tokenbytes is a negative control of SEC-6: values of the protected types compared with bytes.Equal,
// bytes.Compare and reflect.DeepEqual.
package tokenbytes

import (
	"bytes"
	"reflect"

	"github.com/secruna/secruna/pkg/sign"
)

// SameMAC compares two MACs in variable time.
func SameMAC(a, b sign.MAC) bool { return bytes.Equal(a, b) }

// SameToken compares a token with an expected value in variable time.
func SameToken(a sign.Token, want []byte) bool { return bytes.Compare(want, a) == 0 }

// SameNonce compares two nonces in variable time.
func SameNonce(a, b sign.Nonce) bool { return reflect.DeepEqual(a, b) }
