// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
)

// Correcting the reason must preserve strict failure on the real pipeline's
// diagnostics; an unread action cannot silently become a successful scan.
func TestLocalActionStrictExit(t *testing.T) {
	set, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"SCN-603", "SCN-605", "SCN-606", "SCN-609"}
	set = slices.DeleteFunc(set, func(r *rules.Rule) bool { return !slices.Contains(ids, r.ID) })
	if len(set) != len(ids) {
		t.Fatal("required rules missing")
	}
	root := t.TempDir()
	for _, dir := range []string{".git", ".github/workflows"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	const workflow = "on: push\npermissions: {contents: read}\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./dist/action-mirror\n"
	if err := os.WriteFile(filepath.Join(root, ".github/workflows/audit.yml"), []byte(workflow), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"missing", "readable"} {
		t.Run(state, func(t *testing.T) {
			if state == "readable" {
				if err := os.CopyFS(filepath.Join(root, "dist/action-mirror"), os.DirFS("../../integrations/scan-action")); err != nil {
					t.Fatal(err)
				}
			}
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{root}, Rules: set, Scope: "repo"})
			if err != nil {
				t.Fatal(err)
			}
			for _, strict := range []bool{false, true} {
				want := 0
				if strict && state == "missing" {
					want = 2
				}
				if got := scanExit(res.Findings, res.Diagnostics, res.Complete, strict, "low"); got != want {
					t.Errorf("strict=%v: exit=%d, want %d", strict, got, want)
				}
			}
		})
	}
}
