// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// catalogue is a rule set of stable rules plus one experimental and one
// deprecated rule, in id order.
func catalogue() []*Rule {
	mk := func(id, status string) *Rule { return &Rule{ID: id, Status: status} }

	return []*Rule{
		mk("SCN-101", ""), mk("SCN-102", "stable"), mk("SCN-601", ""), mk("SCN-606", "stable"),
		mk("SCN-650", "experimental"), mk("SCN-660", "deprecated"), mk("SCN-704", ""), mk("SCN-707", ""),
	}
}

func ruleIDs(rs []*Rule) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.ID)
	}

	return out
}

func skipped(ids ...string) []Record {
	out := make([]Record, 0, len(ids))
	for _, id := range ids {
		out = append(out, Record{Rule: id, Reason: "rule_skipped"})
	}

	return out
}

// TestSelect covers globs, skip records, rule status and the precedence of
// flags over the configuration (scan-engine §4.12).
func TestSelect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		sel        Selection
		run        []string
		records    []Record
		deprecated []string
		minSev     string
	}{
		{
			name:       "no selection runs every stable and deprecated rule",
			run:        []string{"SCN-101", "SCN-102", "SCN-601", "SCN-606", "SCN-660", "SCN-704", "SCN-707"},
			deprecated: []string{"SCN-660"},
			minSev:     "low",
		},
		{
			name:       "--rule SCN-6* runs only the 6xx rules",
			sel:        Selection{Rules: []string{"SCN-6*"}},
			run:        []string{"SCN-601", "SCN-606", "SCN-660"},
			deprecated: []string{"SCN-660"},
			minSev:     "low",
		},
		{
			name:    "--skip-rule SCN-704 yields one rule_skipped record",
			sel:     Selection{SkipRules: []string{"SCN-704"}, Rules: []string{"SCN-7*"}},
			run:     []string{"SCN-707"},
			records: skipped("SCN-704"),
			minSev:  "low",
		},
		{
			name:    "--rule SCN-6* with --skip-rule SCN-704 still records the skipped rule",
			sel:     Selection{Rules: []string{"SCN-6*"}, SkipRules: []string{"SCN-704", "SCN-66?"}},
			run:     []string{"SCN-601", "SCN-606"},
			records: skipped("SCN-660", "SCN-704"),
			minSev:  "low",
		},
		{
			name:    "--skip-rule is a union with rules.exclude",
			sel:     Selection{Rules: []string{"SCN-1*", "SCN-7*"}, SkipRules: []string{"SCN-704"}, ConfigExclude: []string{"SCN-101"}},
			run:     []string{"SCN-102", "SCN-707"},
			records: skipped("SCN-101", "SCN-704"),
			minSev:  "low",
		},
		{
			name:    "rules.exclude * skips every rule, each with a record",
			sel:     Selection{ConfigExclude: []string{"*"}},
			run:     []string{},
			records: skipped("SCN-101", "SCN-102", "SCN-601", "SCN-606", "SCN-660", "SCN-704", "SCN-707"),
			minSev:  "low",
		},
		{
			name:   "rules.include applies without --rule",
			sel:    Selection{ConfigInclude: []string{"SCN-10?"}},
			run:    []string{"SCN-101", "SCN-102"},
			minSev: "low",
		},
		{
			name:   "--rule overrides rules.include",
			sel:    Selection{Rules: []string{"SCN-70*"}, ConfigInclude: []string{"SCN-10?"}},
			run:    []string{"SCN-704", "SCN-707"},
			minSev: "low",
		},
		{
			name:   "--rule * selects every rule",
			sel:    Selection{Rules: []string{"*"}, ConfigInclude: []string{"SCN-101"}},
			run:    []string{"SCN-101", "SCN-102", "SCN-601", "SCN-606", "SCN-660", "SCN-704", "SCN-707"},
			minSev: "low", deprecated: []string{"SCN-660"},
		},
		{
			name:       "experimental rules run only with --experimental",
			sel:        Selection{Rules: []string{"SCN-6*"}, Experimental: true},
			run:        []string{"SCN-601", "SCN-606", "SCN-650", "SCN-660"},
			deprecated: []string{"SCN-660"},
			minSev:     "low",
		},
		{
			name:   "rules.min_severity applies without --min-severity",
			sel:    Selection{Rules: []string{"SCN-1*"}, ConfigMinSeverity: "medium"},
			run:    []string{"SCN-101", "SCN-102"},
			minSev: "medium",
		},
		{
			name:   "--min-severity overrides rules.min_severity",
			sel:    Selection{Rules: []string{"SCN-1*"}, MinSeverity: "info", ConfigMinSeverity: "high"},
			run:    []string{"SCN-101", "SCN-102"},
			minSev: "info",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Select(catalogue(), tt.sel)
			if err != nil {
				t.Fatalf("Select = %v", err)
			}

			if diff := cmp.Diff(tt.run, ruleIDs(got.Run)); diff != "" {
				t.Errorf("rules run (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.records, got.Skipped); diff != "" {
				t.Errorf("rule_skipped records (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.deprecated, got.Deprecated); diff != "" {
				t.Errorf("deprecated warnings (-want +got):\n%s", diff)
			}

			if got.MinSeverity != tt.minSev {
				t.Errorf("MinSeverity = %q, want %q", got.MinSeverity, tt.minSev)
			}
		})
	}
}

// TestSelectInvalid: a malformed glob, an unknown severity and an include
// glob that selects no rule are errors, never an empty and clean run.
func TestSelectInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		sel  Selection
	}{
		{"malformed --rule glob", Selection{Rules: []string{"SCN-[6"}}},
		{"lower-case --rule", Selection{Rules: []string{"scn-601"}}},
		{"path in --skip-rule", Selection{SkipRules: []string{"SCN-6/*"}}},
		{"empty --rule", Selection{Rules: []string{""}}},
		{"malformed rules.exclude", Selection{ConfigExclude: []string{"SCN-[7"}}},
		{"--rule matching no rule", Selection{Rules: []string{"SCN-9*"}}},
		{"rules.include matching no rule", Selection{ConfigInclude: []string{"SCN-999"}}},
		{"--rule matching only an experimental rule", Selection{Rules: []string{"SCN-650"}}},
		{"unknown --min-severity", Selection{MinSeverity: "severe"}},
		{"unknown rules.min_severity", Selection{ConfigMinSeverity: "none"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Select(catalogue(), tt.sel)
			if !errors.Is(err, ErrSelection) {
				t.Fatalf("Select error = %v, want ErrSelection", err)
			}

			if got.Run != nil || got.Skipped != nil {
				t.Errorf("Select returned rules with an error: %+v", got)
			}
		})
	}
}

// TestApplyMinSeverity: findings below the level are hidden and counted; a
// finding with an unknown severity is never hidden.
func TestApplyMinSeverity(t *testing.T) {
	t.Parallel()

	sev := func(s string) string { return s }
	findings := []string{"critical", "medium", "high", "low", "info", "bogus", ""}

	tests := []struct {
		min    string
		kept   []string
		hidden int
	}{
		{"high", []string{"critical", "high", "bogus", ""}, 3},
		{"low", []string{"critical", "medium", "high", "low", "bogus", ""}, 1},
		{"info", findings, 0},
		{"critical", []string{"critical", "bogus", ""}, 4},
	}
	for _, tt := range tests {
		t.Run(tt.min, func(t *testing.T) {
			t.Parallel()

			kept, hidden := ApplyMinSeverity(findings, tt.min, sev)
			if diff := cmp.Diff(tt.kept, kept); diff != "" {
				t.Errorf("kept (-want +got):\n%s", diff)
			}

			if hidden != tt.hidden {
				t.Errorf("hidden = %d, want %d", hidden, tt.hidden)
			}
		})
	}
}

// TestMinSeverityHidesMedium: with
// --min-severity high a medium finding is hidden and counted once.
func TestMinSeverityHidesMedium(t *testing.T) {
	t.Parallel()

	sel, err := Select(catalogue(), Selection{MinSeverity: "high", ConfigMinSeverity: "low"})
	if err != nil {
		t.Fatal(err)
	}

	type finding struct{ Rule, Severity string }

	kept, hidden := ApplyMinSeverity([]finding{{"SCN-101", "medium"}}, sel.MinSeverity, func(f finding) string { return f.Severity })
	if len(kept) != 0 || hidden != 1 {
		t.Errorf("kept, hidden = %v, %d, want [], 1", kept, hidden)
	}
}
