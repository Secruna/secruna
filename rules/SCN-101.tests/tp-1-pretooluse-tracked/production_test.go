// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package pretooluse_test checks the production pipeline for the committed
// hook fixture (scan-engine §4.5 and §12.2).
package pretooluse_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

// TestProductionCommittedHooks guards a regression: the production scanner must
// not silently assess committed hooks using an empty set of hook subjects.
func TestProductionCommittedHooks(t *testing.T) {
	var catalogue rules.Catalogue
	set, err := catalogue.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, r := range set {
		if r.ID == "SCN-101" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("SCN-101 is absent from the catalogue")
	}
	work := t.TempDir()
	c := ruletest.NewCase("../..", rule, rules.Test{
		Case: "tp-1-pretooluse-tracked", Kind: ruletest.KindTruePositive,
	})
	values, err := ruletest.Verify(t.Context(), set, c, work)
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Scan(t.Context(), engine.Options{
		Paths: []string{filepath.Join(work, "acme-app")}, Scope: "repo",
		Home: filepath.Join(work, "home"), Rules: []*rules.Rule{rule},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("complete=%v kinds=%v findings=%d not_assessed=%+v",
		result.Complete, result.Kinds, len(result.Findings), result.NotAssessed)
	if !result.Complete || !committedHooksAccountedFor(result) {
		t.Fatal("committed hooks must produce critical findings or an explicit rule_skipped record")
	}
	for _, finding := range result.Findings {
		tracked := finding.GitTracked != nil && *finding.GitTracked
		t.Logf("%s path=%s severity=%s git_tracked=%v", finding.RuleID,
			finding.Location.Path, finding.Severity, tracked)
		if finding.RuleID != "SCN-101" || finding.Severity != "critical" || !tracked {
			t.Error("want SCN-101 critical for each tracked hook")
		}
	}
	rendered, err := json.Marshal(result.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := ruletest.CheckRedaction(rendered, values); err != nil {
		t.Fatal(err)
	}
}

func committedHooksAccountedFor(result engine.Result) bool {
	const unit = "local/acme-app"
	if slices.ContainsFunc(result.NotAssessed, func(n schema.NotAssessed) bool {
		return n.RuleID == "SCN-101" && n.Unit == unit && n.Reason == "rule_skipped"
	}) {
		return true
	}
	for _, path := range []string{".claude/settings.json", ".claude/settings.local.json"} {
		if !slices.ContainsFunc(result.Findings, func(f schema.Finding) bool {
			return f.RuleID == "SCN-101" && f.Unit == unit && f.Location.Path == path &&
				f.Severity == "critical" && f.GitTracked != nil && *f.GitTracked
		}) {
			return false
		}
	}
	return true
}

func TestCommittedHooksRejectSilentPass(t *testing.T) {
	for _, tc := range []struct {
		name string
		na   []schema.NotAssessed
	}{
		{"no subjects", nil},
		{"another rule", []schema.NotAssessed{{RuleID: "SCN-102", Unit: "local/acme-app", Reason: "rule_skipped"}}},
		{"another unit", []schema.NotAssessed{{RuleID: "SCN-101", Unit: "local/other", Reason: "rule_skipped"}}},
		{"no reason", []schema.NotAssessed{{RuleID: "SCN-101", Unit: "local/acme-app"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if committedHooksAccountedFor(engine.Result{Complete: true, NotAssessed: tc.na}) {
				t.Fatal("accepted empty findings without an applicable not-assessed record")
			}
		})
	}
}

// TestEvidenceNullContract supplies the rules.Plan.Fields evidence for the
// null contract: an inapplicable function emits a present JSON null.
func TestEvidenceNullContract(t *testing.T) {
	p := rules.Plan{Rule: &rules.Rule{Report: rules.Report{Evidence: map[string]rules.Evidence{
		"command_sha256": {From: "path:/command_line", Fn: "sha256"},
		"host":           {From: "value", Fn: "host"},
		"secret":         {From: "value", Fn: "secret_summary"},
	}}}}
	got, err := json.Marshal(p.Fields(rules.Group{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"command_sha256":null,"host":null,"secret":null}`
	if string(got) != want {
		t.Fatalf("Fields = %s, want %s", got, want)
	}
	t.Logf("rules.Plan.Fields = %s", got)
}
