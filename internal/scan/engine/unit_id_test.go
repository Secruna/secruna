// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestScanUnitID checks Options.UnitID: another id than the resolved one names
// the unit and gives duplicate_unit_id, the resolved id gives no diagnostic,
// and an id for more than one PATH is a usage error.
func TestScanUnitID(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	a, b := filepath.Join(work, "a"), filepath.Join(work, "b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	for id, repeated := range map[string]int{"local/a": 0, "local/a#2": 1} {
		res, err := Scan(t.Context(), Options{Paths: []string{a}, UnitID: id})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, d := range res.Diagnostics {
			if d.Code == "duplicate_unit_id" && d.Unit == id {
				n++
			}
		}
		if len(res.Units) != 1 || res.Units[0].ID != id || n != repeated {
			t.Errorf("%s: units %+v, %d duplicate_unit_id; want one unit and %d", id, res.Units, n, repeated)
		}
	}

	if _, err := Scan(t.Context(), Options{Paths: []string{a, b}, UnitID: "local/a"}); !errors.Is(err, ErrUsage) {
		t.Errorf("a unit id for two PATHs: %v, want ErrUsage", err)
	}
}
