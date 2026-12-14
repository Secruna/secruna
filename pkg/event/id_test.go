// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"strings"
	"testing"
)

// TestValidID (INC-20261213-enrol): an event id is "evt_" and 26 lower-case Crockford base-32 characters of
// 128 bits (conventions §3), so the first character is 0-7 and the value is not zero; Control decodes it so and
// refuses the whole batch otherwise. secruna 0.1.0 to 0.1.3 wrote 26 random characters, three in four of which
// Control refuses.
func TestValidID(t *testing.T) {
	t.Parallel()

	tests := map[string]bool{
		testID:                                 true,
		"evt_7zzzzzzzzzzzzzzzzzzzzzzzzz":       true,
		"evt_" + strings.Repeat("0", 25) + "1": true,
		"evt_th6xw0z1y465b0ssm33nkspkgr":       false, // a 0.1.2 hook id from the owner's log
		"evt_8000000000000000000000000":        false, // 25 characters
		"evt_80000000000000000000000000":       false, // 130 bits
		"evt_" + strings.Repeat("0", 26):       false, // zero
		"evt_01m81tp1hqe00r000002f3eydu":       false, // u is not Crockford
		"evt_01M81TP1HQE00R000002F3EYDH":       false, // upper case
		"dev_01m81tp1hqe00r000002f3eydh":       false,
		"":                                     false,
	}
	for id, want := range tests {
		if got := ValidID(id); got != want {
			t.Errorf("ValidID(%q) = %v, want %v", id, got, want)
		}
	}
}
