// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestStaleFlagDecidesTheWarning (FR-1.14): when tool.feed carries stale, the
// table and the Markdown report print the warning line exactly when it is true, whatever the generation time; the
// header of both prints the feed date.
func TestStaleFlagDecidesTheWarning(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, stale string
		entries     int
		want        bool
	}{
		{"stale", `,"stale":true`, 1, true},
		{"not stale, although old at the generation time", `,"stale":false`, 1, false},
		{"empty stale feed", `,"stale":true`, 0, true},
		{"empty fresh feed", `,"stale":false`, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := loadResult(t, sampleMarkdownResult)
			res.Tool = json.RawMessage(fmt.Sprintf(`{"name":"secruna","version":"0.1.0","rules_version":"2026.11","rules_count":45,`+
				`"feed":{"feed_version":3,"published_at":"2026-09-18T09:00:00.000Z","source":"updated","entries":%d%s}}`, tc.entries, tc.stale))

			md := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})

			table, err := RenderTable(res, TableOptions{Width: 120})
			if err != nil {
				t.Fatalf("RenderTable: %v", err)
			}

			const warning = "the known-bad feed was published on 2026-09-18, more than 30 days before the scan date; " +
				"it is still applied, but servers listed since then are not matched."

			for format, out := range map[string]string{"markdown": md, "table": string(table)} {
				if got := strings.Contains(strings.Join(strings.Fields(out), " "), warning); got != tc.want {
					t.Errorf("%s: warning line %v, want %v:\n%s", format, got, tc.want, out[:min(len(out), 600)])
				}

				if !strings.Contains(out, "known-bad feed 2026-09-18") {
					t.Errorf("%s: the header does not print the feed date:\n%s", format, out[:min(len(out), 600)])
				}
			}
		})
	}
}

// TestStaleTextWithoutTheFlag: a result without tool.feed.stale is judged at the generation time, and the warning
// names that reference, not the scan date.
func TestStaleTextWithoutTheFlag(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Run = json.RawMessage(`{"deterministic":false}`)
	res.Tool = json.RawMessage(`{"name":"secruna","version":"0.1.0","rules_version":"2026.11","rules_count":45,` +
		`"feed":{"feed_version":3,"published_at":"2026-09-18T09:00:00.000Z","source":"updated","entries":1}}`)

	const warning = "the known-bad feed was published on 2026-09-18, more than 30 days before this report was generated; " +
		"it is still applied, but servers listed since then are not matched."

	if md := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}); !strings.Contains(md, warning) {
		t.Errorf("markdown: want %q:\n%s", warning, md[:min(len(md), 600)])
	}
}

// TestStaleInJSON: report.Feed.Stale reaches tool.feed.stale, and a feed whose staleness was not evaluated has no
// stale member.
func TestStaleInJSON(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	for _, tc := range []struct {
		stale *bool
		want  string
	}{{&yes, `"stale":true`}, {&no, `"stale":false`}, {nil, ""}} {
		got := tool(Tool{Version: "0.1.0", RulesVersion: "2026.11", Feed: Feed{Version: 3, PublishedAt: "2026-11-18T09:00:00.000Z", Source: "embedded", Entries: 1, Stale: tc.stale}})

		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}

		if tc.want == "" && strings.Contains(string(raw), `"stale"`) || tc.want != "" && !strings.Contains(string(raw), tc.want) {
			t.Errorf("tool = %s, want %q", raw, tc.want)
		}
	}
}

// TestFallbackFeedIsNotAssessed: the development fallback (no entries,
// no stale member) is never judged at the generation time. A generation time years after published_at gives the
// Markdown line "not assessed" and no staleness warning; the table prints no feed and no warning.
func TestFallbackFeedIsNotAssessed(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Run = json.RawMessage(`{"deterministic":false}`)
	res.Tool = json.RawMessage(`{"name":"secruna","version":"0.1.0","rules_version":"2026.11","rules_count":45,` +
		`"feed":{"feed_version":1,"published_at":"2026-11-01T00:00:00.000Z","source":"embedded","entries":0}}`)

	md := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt().AddDate(3, 0, 0)})
	if !strings.Contains(md, "feed staleness: not assessed") || strings.Contains(md, "more than 30 days") {
		t.Errorf("markdown: want the staleness not assessed and no warning:\n%s", md[:min(len(md), 600)])
	}

	table, err := RenderTable(res, TableOptions{Width: 120})
	if err != nil {
		t.Fatalf("RenderTable: %v", err)
	}

	if !strings.Contains(string(table), "known-bad feed: none") || strings.Contains(string(table), "more than 30 days") {
		t.Errorf("table: want no feed and no warning:\n%s", table[:min(len(table), 600)])
	}
}
