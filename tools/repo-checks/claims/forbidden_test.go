// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestForbiddenNamesTheEntryAsGiven checks that a hit carries the entry of the
// caller's list unchanged, also when a quoted form of it would be escaped, and
// that a quoted prohibition is no hit.
func TestForbiddenNamesTheEntryAsGiven(t *testing.T) {
	t.Parallel()

	words := []string{`so-called "safe" mode`, `c:\safe`, "plain"}
	text := "A plain text.\n\nThe so-called \"safe\" mode of C:\\safe.\n\n<!-- claims:quote -->\nNot plain.\n"

	want := []string{"1: plain", `3: so-called "safe" mode`, `3: c:\safe`}
	if diff := cmp.Diff(want, Forbidden("README.md", text, words)); diff != "" {
		t.Errorf("Forbidden (-want +got):\n%s", diff)
	}
}
