// Package mathrand is a negative control of SEC-6: math/rand in a file that is not a test.
package mathrand

import "math/rand"

// Pick returns a predictable number.
func Pick() int { return rand.Intn(6) }
