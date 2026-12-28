package tokenflow

import (
	. "bytes"

	"github.com/secruna/secruna/pkg/sign"
)

// Dot compares two tokens with a function of a dot import.
func Dot(a, b sign.Token) bool { return Equal(a, b) }
