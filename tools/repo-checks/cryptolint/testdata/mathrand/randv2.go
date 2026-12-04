package mathrand

import "math/rand/v2"

// PickV2 returns a predictable number.
func PickV2() int { return rand.IntN(6) }
