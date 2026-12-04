// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanGitIndexInput: a repository unit whose git index was read gives
// the rules the git_index input (scan-engine §2.7, §4.15(b)), so a rule
// with requires.inputs [git_index] (SCN-706) is evaluated; a missing or
// unreadable index does not, and the rule fails closed as not_assessed
// git_state_unknown with no finding.
func TestScanGitIndexInput(t *testing.T) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == "SCN-706" })
	if i < 0 {
		t.Fatal("SCN-706 is not in the catalogue")
	}
	files, err := gitindex.Synthesize(gitindex.Spec{Tracked: []string{".codex/auth.json"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		index []byte // nil: no index file
		read  bool
	}{
		{"read", files.Index, true},
		{"missing", nil, false},
		{"unreadable", []byte("not a git index"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(repo, ".codex"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, ".codex", "auth.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.index != nil {
				if err := os.WriteFile(filepath.Join(repo, ".git", "index"), tc.index, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: all[i : i+1]})
			if err != nil {
				t.Fatal(err)
			}
			unknown := slices.ContainsFunc(got.NotAssessed, func(n schema.NotAssessed) bool {
				return n.RuleID == "SCN-706" && n.Reason == "git_state_unknown"
			})
			if tc.read {
				if unknown || len(got.NotAssessed) != 0 || len(got.Findings) != 1 || got.Findings[0].Severity != "critical" {
					t.Fatalf("read index: findings=%+v not assessed=%+v, want one critical finding", got.Findings, got.NotAssessed)
				}
				return
			}
			if !unknown || len(got.Findings) != 0 {
				t.Fatalf("%s index: findings=%+v not assessed=%+v, want none and git_state_unknown", tc.name, got.Findings, got.NotAssessed)
			}
		})
	}
}
