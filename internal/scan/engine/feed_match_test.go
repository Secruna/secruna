// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestScanFeedMatch: Options.Feed reaches SCN-503 through Scan; without a
// feed the rule is not assessed (rule_skipped), never "no finding".
func TestScanFeedMatch(t *testing.T) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == "SCN-503" })
	if i < 0 {
		t.Fatal("SCN-503 is not in the catalogue")
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	mcp := `{"mcpServers":{"mail":{"command":"npx","args":["-y","postmark-mcp@1.0.16"]}}}`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcp), 0o600); err != nil {
		t.Fatal(err)
	}
	feed := &rules.Feed{Version: 3, PublishedAt: "2026-11-20T08:00:00.000Z", Entries: []rules.FeedEntry{{
		ID: "SKB-2025-0001", Kind: "malicious", Status: "active", SourceURLs: []string{"https://advisories.example.com/x"},
		Match: []rules.FeedCondition{{Type: "package", Ecosystem: "npm", Name: "postmark-mcp", Affected: []rules.FeedRange{{Introduced: "1.0.16"}}}},
	}}}
	got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: all[i : i+1], Feed: feed})
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Severity != "critical" || len(got.NotAssessed) != 0 {
		t.Fatalf("Scan with feed = %+v, %v", got, err)
	}
	got, err = Scan(t.Context(), Options{Paths: []string{repo}, Rules: all[i : i+1]})
	if err != nil || len(got.Findings) != 0 || len(got.NotAssessed) != 1 || got.NotAssessed[0].Reason != "rule_skipped" {
		t.Fatalf("Scan without feed = %+v, %v", got, err)
	}
}
