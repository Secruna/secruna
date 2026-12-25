// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// TestRulesFeedClientAdvisories: the client_advisories of a verified feed reach the detectors' feed (SCN-707)
// field by field and in the order of the feed. Every field has a distinct value, so that a dropped or swapped
// field (fixed_in for introduced_in) fails.
func TestRulesFeedClientAdvisories(t *testing.T) {
	t.Parallel()

	keys, _ := testFeed(t)
	signed := resignWith(t, func(doc map[string]any) {
		doc["client_advisories"] = []any{
			map[string]any{
				"client": "cursor", "advisory_id": "CVE-2025-0001", "aliases": []any{"GHSA-2222-3333-4444"}, "fixed_in": "1.3.9",
				"introduced_in": "1.0.0", "severity": "high", "summary": "s", "source_url": "https://advisories.example.com/c",
			},
			map[string]any{
				"client": "claude-code", "advisory_id": "CVE-2025-0002", "fixed_in": "1.0.111", "severity": "medium",
				"source_url": "https://advisories.example.com/a",
			},
		}
	})

	snap, _, err := feed.Select(t.Context(), feed.Options{Keys: keys, Embedded: []byte(signed), Today: "2026-11-27"})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	want := []rules.ClientAdvisory{
		{
			Client: "cursor", AdvisoryID: "CVE-2025-0001", FixedIn: "1.3.9", IntroducedIn: "1.0.0", Severity: "high",
			SourceURL: "https://advisories.example.com/c",
		},
		{Client: "claude-code", AdvisoryID: "CVE-2025-0002", FixedIn: "1.0.111", Severity: "medium", SourceURL: "https://advisories.example.com/a"},
	}
	if diff := cmp.Diff(want, cli.RulesFeed(snap).ClientAdvisories); diff != "" {
		t.Errorf("client advisories (-want +got):\n%s", diff)
	}
}

// TestScanWithoutVerifiedFeed: when no feed verifies, the selection is the development fallback, which has no
// entries. The detectors then get no feed at all, so SCN-503 is recorded as not assessed, never "no finding".
func TestScanWithoutVerifiedFeed(t *testing.T) {
	if got := cli.RulesFeed(feed.DevelopmentFallback()); got != nil {
		t.Errorf("the fallback gives the detectors the feed %+v, want none", got)
	}

	feedHome(t, "")

	repo := filepath.Join(t.TempDir(), "repo")
	materialise(t, repo)

	keys, embedded := testFeed(t)

	for _, tc := range []struct {
		name     string
		keys     *sign.FeedKeys
		embedded []byte
		skipped  bool
	}{
		{"no feed", nil, nil, true},
		{"embedded feed does not verify", keys, []byte("{}"), true},
		{"verified feed", keys, embedded, false},
	} {
		var out, errs bytes.Buffer

		args := []string{"scan", "--today", "2026-11-27", "--fail-on", "none", "--format", "json", repo}
		if code := cli.RunWithFeed(t.Context(), args, &out, &errs, cli.Build{Version: "0.1.0"}, tc.keys, tc.embedded); code != cli.ExitOK {
			t.Fatalf("%s: exit %d\n%s", tc.name, code, errs.String())
		}

		var res schema.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		got := slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool {
			return n.RuleID == "SCN-503" && n.Reason == "rule_skipped" && n.Path == ""
		})
		if got != tc.skipped {
			t.Errorf("%s: SCN-503 not assessed: %v, want %v (%+v)", tc.name, got, tc.skipped, res.NotAssessed)
		}
	}
}
