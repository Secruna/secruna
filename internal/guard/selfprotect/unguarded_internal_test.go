// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import "testing"

// TestUnguardedListIsParsedOnce: the hook path reads the list several times per call, so every
// read returns the same parsed lists, and an append by one caller cannot reach another.
func TestUnguardedListIsParsedOnce(t *testing.T) {
	t.Parallel()
	a, err := unguarded()
	if err != nil {
		t.Fatal(err)
	}
	b, err := unguarded()
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string][2][]string{
		"programs": {a.programs, b.programs}, "packages": {a.packages, b.packages},
		"args": {a.args, b.args}, "names": {a.names, b.names},
	} {
		if &l[0][0] != &l[1][0] {
			t.Errorf("%s: parsed again", name)
		}
		if len(l[0]) != cap(l[0]) {
			t.Errorf("%s: length %d, capacity %d: an append would write into the shared list", name, len(l[0]), cap(l[0]))
		}
	}
}
