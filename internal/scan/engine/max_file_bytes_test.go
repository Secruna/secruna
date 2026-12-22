// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanMaxFileBytes: walk.max_file_bytes lowers the repository walk's
// file limit. A candidate above it is refused with file_too_large and its
// rule is not assessed, never clean; 0 keeps the default limit.
func TestScanMaxFileBytes(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	selected := slices.DeleteFunc(slices.Clone(set), func(r *rules.Rule) bool { return r.ID != "SCN-601" })

	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	wf := "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		max     int64
		refused bool
	}{
		{"default", 0, false},
		{"above the file", int64(len(wf)), false},
		{"below the file", 64, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: selected, MaxFileBytes: tc.max})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			tooLarge := slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
				return d.Code == "file_too_large" && d.Path == ".github/workflows/audit.yml"
			})
			unassessed := slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool { return n.RuleID == "SCN-601" })
			if tooLarge != tc.refused || unassessed != tc.refused || (len(res.Findings) == 0) != tc.refused {
				t.Errorf("file_too_large %t, not assessed %t, %d findings; want refused %t",
					tooLarge, unassessed, len(res.Findings), tc.refused)
			}
		})
	}
}
