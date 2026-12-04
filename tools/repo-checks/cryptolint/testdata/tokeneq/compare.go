// Package tokeneq is a negative control of SEC-6: two Token values compared with ==.
package tokeneq

import "github.com/secruna/secruna/pkg/sign"

// Same compares two tokens in variable time.
func Same(a, b sign.Token) bool { return a == b }
