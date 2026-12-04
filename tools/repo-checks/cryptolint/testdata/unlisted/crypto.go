// Package unlisted is a negative control of SEC-6: a cryptography module that tech-stack.md §2 does not pin.
package unlisted

import "github.com/cloudflare/circl/sign/ed448"

// Size returns the seed size of the unlisted module.
func Size() int { return ed448.SeedSize }
