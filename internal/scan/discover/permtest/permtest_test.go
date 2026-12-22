// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package permtest_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover/permtest"
)

// TestDenyListing: the directory cannot be listed, a name below it can still
// be looked up, and the listing works again after the test.
func TestDenyListing(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "blocked")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("denied", func(t *testing.T) {
		permtest.DenyListing(t, dir)

		if _, err := os.ReadDir(dir); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("ReadDir = %v, want a permission error", err)
		}
		if fi, err := os.Lstat(filepath.Join(dir, "sub")); err != nil || !fi.IsDir() {
			t.Errorf("Lstat of a name below = %v, %v; want the directory", fi, err)
		}
	})

	if _, err := os.ReadDir(dir); err != nil {
		t.Errorf("ReadDir after the test = %v, want the listing restored", err)
	}
}
