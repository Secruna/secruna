// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package permtest

import "testing"

// DenyListing makes the directory dir unlistable but keeps it searchable, so
// that a lookup of a name below it succeeds and a listing fails with a
// permission error. The permission is restored when the test ends.
func DenyListing(t testing.TB, dir string) {
	t.Helper()

	restore, err := denyListing(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := restore(); err != nil {
			t.Error(err)
		}
	})
}
