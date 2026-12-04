package clean

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// Tests may use math/rand for reproducible inputs and compare values in variable time.
func TestFresh(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: deterministic test input, not a secret
	if n := Fresh(); len(n) != 16 || bytes.Equal(n, Fresh()) || r.IntN(6) > 5 {
		t.Error("Fresh")
	}
}
