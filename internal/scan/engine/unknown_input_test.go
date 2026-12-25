// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestMissingGitIndexIsNoDetectorError: without a git index nobody can tell
// whether a settings file is tracked. The rule that asks is not assessed as
// git_state_unknown and yields no finding; it leaves no error-class
// diagnostic, because no detector failed.
func TestMissingGitIndexIsNoDetectorError(t *testing.T) {
	const ruleID = "SCN-103"
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == ruleID })
	if i < 0 {
		t.Fatalf("%s is not in the catalogue", ruleID)
	}
	root := t.TempDir()
	for name, data := range map[string]string{
		".git/config":                 "",
		".claude/settings.local.json": `{"enableAllProjectMcpServers": true}`,
		".mcp.json":                   `{"mcpServers": {"acme": {"command": "acme-mcp"}}}`,
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{root}, Rules: all[i : i+1], Scope: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Units) != 1 || len(res.Findings) != 0 {
		t.Fatalf("units %+v, findings %+v; want one unit without a finding", res.Units, res.Findings)
	}
	want := []schema.NotAssessed{{
		RuleID: ruleID, Unit: res.Units[0].ID, Path: ".claude/settings.local.json",
		Reason: "git_state_unknown", Detail: "git_index_unavailable",
	}}
	if diff := cmp.Diff(want, res.NotAssessed); diff != "" {
		t.Errorf("not assessed (-want +got):\n%s", diff)
	}
	for _, d := range res.Diagnostics {
		if d.Class == "error" {
			t.Errorf("error diagnostic %+v, want none", d)
		}
	}
}
