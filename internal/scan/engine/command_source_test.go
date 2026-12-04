// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestSourceRelationships(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"SCN-101", "SCN-107", "SCN-201", "SCN-303"} {
		t.Run(id, func(t *testing.T) {
			r := &rules.Rule{ID: id, Confidence: "high", Severity: rules.Severity{Default: "high", CombinedWith: []rules.Combination{{Rule: "SCN-701", Within: "file", Severity: "critical"}}}}
			source := commandSource{unit: "local/acme", client: "acme", file: "hooks.json", kind: "hook", line: 1, column: 4}
			collector := Finding{RuleID: id, Unit: source.unit, Location: Location{Path: source.file}, Fingerprint: "collector", commandSource: source, Evidence: map[string]any{}}
			pattern := map[string]any{"pattern": "download_exec", "program": "sh", "segment": int64(1)}
			danger := Finding{RuleID: "SCN-701", Unit: source.unit, Location: Location{Path: "scripts/check.sh"}, Fingerprint: "danger", commandSource: source, commandPatterns: []any{pattern}}
			score := func(f Finding, r *rules.Rule) Scored {
				t.Helper()
				s, err := Score(Input{Finding: f, Rule: r})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			d := score(danger, &rules.Rule{ID: "SCN-701", Confidence: "high", Severity: rules.Severity{Default: "critical"}})
			c := score(collector, r)
			// Repeated input must not duplicate relations or pattern evidence.
			fs := []Scored{c, c, d, d}
			got, err := Combine(fs)
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Severity != "critical" {
				t.Error("cross-file source not raised")
			}
			want := []Related{{RuleID: id, Fingerprint: "collector", Relation: "combined_with"}, {RuleID: id, Fingerprint: "collector", Relation: "source_of"}}
			if diff := cmp.Diff(want, got[2].Related); diff != "" {
				t.Error(diff)
			}
			if diff := cmp.Diff([]any{pattern}, got[0].Evidence["dangerous_patterns"]); diff != "" {
				t.Error(diff)
			}
			if _, ok := c.Finding.Evidence["dangerous_patterns"]; ok {
				t.Error("Combine mutated scored evidence")
			}
			for _, tc := range []string{"unit", "client", "file", "column", "absent", "none"} {
				t.Run(tc, func(t *testing.T) {
					other := c
					var in []Scored
					switch tc {
					case "unit":
						other.Finding.commandSource.unit = "local/other"
					case "client":
						other.Finding.commandSource.client = "other"
					case "file":
						other.Finding.commandSource.file = "other.json"
					case "column":
						other.Finding.commandSource.column++
					case "absent":
						other.Finding.commandSource = commandSource{}
					case "none":
						// No SCN-701 finding at all, with and without own patterns.
						withPatterns := other
						withPatterns.Finding.commandPatterns = []any{}
						in = []Scored{other, withPatterns, other}
					}
					if tc != "none" {
						in = []Scored{other, d}
					}
					out, err := Combine(in)
					if err != nil {
						t.Fatal(err)
					}
					if out[0].Severity != "high" || len(out[0].Related) != 0 || len(out[1].Related) != 0 {
						t.Error("unrelated or unknown source linked")
					}
					// An unlinked collector keeps the evidence its rule declares.
					for _, f := range out {
						if _, ok := f.Evidence["dangerous_patterns"]; ok && f.RuleID == id {
							t.Errorf("unlinked %s finding got dangerous_patterns evidence", id)
						}
					}
				})
			}
			slices.Reverse(fs)
			again, err := Combine(fs)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(got[2].Related, again[0].Related); diff != "" {
				t.Error(diff)
			}
		})
	}
}
