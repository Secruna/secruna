// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSourceControlCombinedProduction runs the shipped SCN-506 and SCN-509
// through the public scan entry point, not the golden harness: the GitHub
// server whose tools are all auto-approved is high on both rules and each
// finding names the other; the second GitHub server, which is not
// auto-approved, stays medium and unrelated.
func TestSourceControlCombinedProduction(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var selected []*rules.Rule
	for _, r := range set {
		if r.ID == "SCN-506" || r.ID == "SCN-509" {
			selected = append(selected, r)
		}
	}
	if len(selected) != 2 {
		t.Fatalf("found %d of SCN-506 and SCN-509", len(selected))
	}
	repo := t.TempDir()
	for name, data := range map[string]string{
		".mcp.json":             `{"mcpServers":{"github":{"command":"docker","args":["run","-i","--rm","ghcr.io/github/github-mcp-server"]},"github-other":{"command":"github-mcp-server","args":["stdio"]}}}`,
		".claude/settings.json": `{"permissions":{"allow":["mcp__github__*"]}}`,
	} {
		p := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: selected})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotAssessed) != 0 {
		t.Fatalf("not assessed: %+v", res.NotAssessed)
	}
	byFingerprint := map[string]string{}
	for _, f := range res.Findings {
		byFingerprint[f.Fingerprint] = f.RuleID
	}
	var got []string
	for _, f := range res.Findings {
		line := f.RuleID + " " + f.Severity + " " + f.Location.Path
		for _, r := range f.Related {
			line += " -> " + byFingerprint[r.Fingerprint] + " " + r.Relation
		}
		got = append(got, line)
	}
	slices.Sort(got)
	want := []string{
		"SCN-506 high .claude/settings.json -> SCN-509 combined_with",
		"SCN-509 high .mcp.json -> SCN-506 combined_with",
		"SCN-509 medium .mcp.json",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}
