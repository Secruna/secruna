// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package setup_test checks SCN-203's severity when a setup file is unparsed
// (scan-engine §4.5 and §4.6).
package setup_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestUnparsedSetupFile guards an unparsed setup file through discovery, parsing and scoring.
// The standard rule harness cannot assert expected not_assessed records.
func TestUnparsedSetupFile(t *testing.T) {
	var catalogue rules.Catalogue
	set, err := catalogue.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, r := range set {
		if r.ID == "SCN-203" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("SCN-203 missing")
	}
	for _, tc := range []struct {
		name, golden string
	}{
		{"malformed", "expected.json"},
		{"oversized", "expected.json"},
		{"absent", "absent.expected.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			repo := filepath.Join(work, "acme-app")
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(name string) []byte {
				t.Helper()
				data, err := os.ReadFile(filepath.Join("unparsed", name))
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			write(filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"))
			write(filepath.Join(repo, ".cursor", "environment.json"), read("environment.json"))
			broken := filepath.Join(repo, ".cursor", "worktrees.json")
			if tc.name != "absent" {
				write(broken, read("worktrees.json"))
				if tc.name == "oversized" {
					if err := os.Truncate(broken, discover.MaxCandidateBytes+1); err != nil {
						t.Fatal(err)
					}
				}
			}
			result, err := engine.Scan(t.Context(), engine.Options{
				Paths: []string{repo}, Scope: "repo", Home: filepath.Join(work, "home"), Rules: []*rules.Rule{rule},
			})
			if err != nil {
				t.Fatal(err)
			}
			// Prove this is the no-command-node failure, not an Unknown command value.
			commands := 0
			for _, n := range result.Nodes {
				if n.Kind == parse.KindCommand {
					commands++
					if n.File != ".cursor/environment.json" {
						t.Errorf("unexpected command node from %s", n.File)
					}
				}
			}
			if commands != 1 {
				t.Errorf("command nodes = %d, want 1", commands)
			}
			findings, unassessed := []any{}, []any{}
			for _, f := range result.Findings {
				findings = append(findings, map[string]any{"rule_id": f.RuleID, "path": f.Location.Path, "severity": f.Severity})
			}
			for _, n := range result.NotAssessed {
				unassessed = append(unassessed, map[string]any{"rule_id": n.RuleID, "path": n.Path, "reason": n.Reason})
			}
			got := map[string]any{"findings": findings, "not_assessed": unassessed}
			var want map[string]any
			if err := json.Unmarshal(read(tc.golden), &want); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("scan (-want +got):\n%s", diff)
			}
			t.Logf("findings=%v not_assessed=%v command_nodes=%d", findings, unassessed, commands)
		})
	}
}
