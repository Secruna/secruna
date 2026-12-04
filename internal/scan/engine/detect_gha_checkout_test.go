// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestScanSCN602ProductionPath runs SCN-602 through Scan (discovery, the
// workflow step producer, the detector runner, severity) on a repository on
// disk, so the rule is proven in a real scan and not only in the golden
// harness. A workflow that cannot be parsed is
// not_assessed for the rule, never a silent pass (checklist S4).
func TestScanSCN602ProductionPath(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, r := range all {
		if r.ID == "SCN-602" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("SCN-602 is not a built-in rule")
	}

	fixture := func(c string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("../../../rules/SCN-602.tests", c, "tree/dot-github/workflows/review.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	type finding struct{ Rule, Severity, Path, Key string }
	type record struct{ Rule, Path, Reason string }

	for _, tc := range []struct {
		name     string
		workflow []byte
		findings []finding
		records  []record
	}{
		{
			name:     "head checkout at the root before the agent",
			workflow: fixture("tp-1-prt-head-sha"),
			findings: []finding{{"SCN-602", "critical", ".github/workflows/review.yml", "/jobs/review/steps/1"}},
		},
		{
			name:     "checkout v7 without the unsafe flag",
			workflow: fixture("tp-5-v7-refuses"),
			findings: []finding{{"SCN-602", "medium", ".github/workflows/review.yml", "/jobs/review/steps/1"}},
		},
		{
			name:     "head checkout into a subdirectory",
			workflow: fixture("tn-1-subdirectory"),
		},
		{
			name:     "unparsable workflow",
			workflow: []byte("on: [pull_request_target\njobs: {\n"),
			records:  []record{{"SCN-602", ".github/workflows/review.yml", "input_unparsed"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			repo := t.TempDir()
			dir := filepath.Join(repo, ".github", "workflows")
			if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "review.yml"), tc.workflow, 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{rule}, Scope: "repo"})
			if err != nil {
				t.Fatal(err)
			}

			var gotF []finding
			for _, f := range res.Findings {
				gotF = append(gotF, finding{f.RuleID, f.Severity, f.Location.Path, f.Location.Key})
			}
			var gotR []record
			for _, na := range res.NotAssessed {
				gotR = append(gotR, record{na.RuleID, na.Path, na.Reason})
			}
			if diff := cmp.Diff(tc.findings, gotF); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.records, gotR); diff != "" {
				t.Errorf("not_assessed (-want +got):\n%s", diff)
			}
		})
	}
}
