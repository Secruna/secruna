// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// TestCoverageTenKeysAlways: with no rule, no finding and no unit the
// coverage still has exactly ASI01 to ASI10, each not_assessed with the note
// of FR-1.13 (criterion 2).
func TestCoverageTenKeysAlways(t *testing.T) {
	got := Coverage(CoverageInput{Version: "0.1.0", Complete: true})
	if len(got) != asiCount {
		t.Fatalf("coverage has %d keys, want %d", len(got), asiCount)
	}

	for i := 1; i <= asiCount; i++ {
		id := fmt.Sprintf("ASI%02d", i)

		e, ok := got[id]
		if !ok {
			t.Fatalf("coverage lacks %s", id)
		}

		if e.Status != "not_assessed" || e.Note != "not assessed by Scan 0.1.0" {
			t.Errorf("%s = %+v, want not_assessed with the note", id, e)
		}
	}
}

// TestCoverageStatuses: the three statuses (criteria 2 and 3).
func TestCoverageStatuses(t *testing.T) {
	rules := []RuleInfo{
		{ID: "SCN-501", ASI: []string{"ASI03"}},
		{ID: "SCN-702", ASI: []string{"ASI03", "ASI02"}},
		{ID: "SCN-101", ASI: []string{"ASI05"}},
	}
	findings := []schema.Finding{{RuleID: "SCN-501", ASI: []string{"ASI03"}}, {RuleID: "SCN-101", ASI: []string{"ASI05"}}}
	units := []string{"github.com/acme/app", "user"}
	noRule := CoverageEntry{Status: "not_assessed", Rules: []string{}, RulesNotAssessed: []string{}, Note: "not assessed by Scan 0.1.0"}

	for _, tc := range []struct {
		name        string
		notAssessed []schema.NotAssessed
		complete    bool
		want        map[string]CoverageEntry
	}{
		{
			name:        "one rule not assessed for one unit",
			notAssessed: []schema.NotAssessed{{RuleID: "SCN-702", Unit: "user", Reason: "input_unparsed"}},
			complete:    true,
			want: map[string]CoverageEntry{
				"ASI02": {Status: "partially_assessed", Rules: []string{"SCN-702"}, RulesNotAssessed: []string{"SCN-702"}},
				"ASI03": {Status: "partially_assessed", Findings: 1, Rules: []string{"SCN-501", "SCN-702"}, RulesNotAssessed: []string{"SCN-702"}},
				"ASI05": {Status: "assessed", Findings: 1, Rules: []string{"SCN-101"}, RulesNotAssessed: []string{}},
			},
		},
		{
			name: "every rule of a category not assessed for every unit",
			notAssessed: []schema.NotAssessed{
				{RuleID: "SCN-101", Unit: "user", Reason: "input_unparsed"},
				{RuleID: "SCN-101", Unit: "github.com/acme/app", Reason: "input_unparsed"},
				{RuleID: "SCN-702", Reason: "rule_skipped"},
			},
			complete: true,
			want: map[string]CoverageEntry{
				"ASI02": {Status: "not_assessed", Rules: []string{"SCN-702"}, RulesNotAssessed: []string{"SCN-702"}},
				"ASI03": {Status: "partially_assessed", Findings: 1, Rules: []string{"SCN-501", "SCN-702"}, RulesNotAssessed: []string{"SCN-702"}},
				"ASI05": {Status: "not_assessed", Findings: 1, Rules: []string{"SCN-101"}, RulesNotAssessed: []string{"SCN-101"}},
			},
		},
		{
			name:     "an incomplete run assesses nothing fully",
			complete: false,
			want: map[string]CoverageEntry{
				"ASI02": {Status: "partially_assessed", Rules: []string{"SCN-702"}, RulesNotAssessed: []string{}},
				"ASI03": {Status: "partially_assessed", Findings: 1, Rules: []string{"SCN-501", "SCN-702"}, RulesNotAssessed: []string{}},
				"ASI05": {Status: "partially_assessed", Findings: 1, Rules: []string{"SCN-101"}, RulesNotAssessed: []string{}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Coverage(CoverageInput{
				Version: "0.1.0", Rules: rules, Findings: findings, NotAssessed: tc.notAssessed,
				Units: units, Complete: tc.complete,
			})
			for i := 1; i <= asiCount; i++ {
				id := fmt.Sprintf("ASI%02d", i)

				want, ok := tc.want[id]
				if !ok {
					want = noRule
				}

				want.Name = asiTitles()[i-1]
				if diff := cmp.Diff(want, got[id]); diff != "" {
					t.Errorf("%s (-want +got):\n%s", id, diff)
				}
			}
		})
	}
}

// A missing rule_id must not make a unit or file gap disappear from coverage.
func TestCoverageUnscopedGaps(t *testing.T) {
	for _, tc := range []struct {
		name, asi, path, unit, status string
	}{
		{name: "scope_not_scanned", unit: "user", status: "partially_assessed"},
		{name: "input_unparsed", unit: "user", path: ".cursor/mcp.json", status: "partially_assessed"},
		{name: "tree_truncated", unit: "user", status: "partially_assessed"},
		{name: "detector_error", unit: "user", status: "partially_assessed"},
		{name: "git_state_unknown", unit: "user", status: "partially_assessed"},
		{name: "unsupported_in_mode", unit: "user", status: "partially_assessed"},
		{name: "category gap", asi: "ASI03", unit: "user", status: "partially_assessed"},
		{name: "whole run gap", status: "not_assessed"},
		{name: "file gap without unit", path: ".cursor/mcp.json", status: "partially_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Coverage(CoverageInput{
				Version: "0.1.0", Complete: true, Units: []string{"acme", "user"},
				Rules:       []RuleInfo{{ID: "SCN-501", ASI: []string{"ASI03"}}, {ID: "SCN-101", ASI: []string{"ASI05"}}},
				NotAssessed: []schema.NotAssessed{{ASI: tc.asi, Unit: tc.unit, Path: tc.path, Reason: tc.name}},
			})
			names := map[string]string{"ASI03": "Identity & Privilege Abuse", "ASI05": "Unexpected Code Execution"}
			for id, rule := range map[string]string{"ASI03": "SCN-501", "ASI05": "SCN-101"} {
				want := CoverageEntry{Name: names[id], Status: tc.status, Rules: []string{rule}, RulesNotAssessed: []string{rule}}
				if tc.asi != "" && tc.asi != id {
					want.Status, want.RulesNotAssessed = "assessed", []string{}
				}
				if diff := cmp.Diff(want, got[id]); diff != "" {
					t.Errorf("%s (-want +got):\n%s", id, diff)
				}
			}
			if got["ASI07"].Status != "not_assessed" || got["ASI07"].Note != "not assessed by Scan 0.1.0" {
				t.Error("a gap changed the no-rule category")
			}
		})
	}
}

// TestCoverageNames: the name of a category is its OWASP title, the same one
// that the Markdown and PDF tables print.
func TestCoverageNames(t *testing.T) {
	cov := Coverage(CoverageInput{Version: "0.1.0", Complete: true})
	if got := cov["ASI01"].Name; got != "Agent Goal Hijack" {
		t.Errorf("ASI01 is named %q", got)
	}

	pdf, _ := pdfASI(cov, "0.1.0")
	for i, row := range mdASI(cov, "0.1.0") {
		id := fmt.Sprintf("ASI%02d", i+1)
		if want := id + " " + cov[id].Name; row[0] != want || pdf[i][0] != want {
			t.Errorf("Markdown %q, PDF %q, coverage %q", row[0], pdf[i][0], want)
		}
	}
}
