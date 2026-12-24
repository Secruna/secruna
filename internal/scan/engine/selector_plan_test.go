// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// TestScanAssessesSelectorJoinRules: a built-in rule without a requires
// block and without a detector is never rule_skipped by the production path
// on its own true-positive fixtures. Selector rules with let bindings or a
// unit_has/unit_lacks join (SCN-101, SCN-103 and others) and branch rules,
// with or without let bindings, joins and severity cases, run on their plan,
// as the rule-test harness runs them (scan-engine §4.3).
// No rule id is special-cased.
func TestScanAssessesSelectorJoinRules(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set {
		// A requires block stays with rules.EvaluateContext, which checks it.
		if r.Requires != nil || r.Match.Detector != "" {
			continue
		}
		// The engine gives a rule no scan configuration yet, so in_config is
		// Unknown and a branch that needs it is reported as rule_skipped.
		if src, err := json.Marshal(r.Match.Branches); err != nil {
			t.Fatal(err)
		} else if bytes.Contains(src, []byte(`"in_config"`)) {
			continue
		}
		for _, tc := range r.Tests {
			if tc.Kind != ruletest.KindTruePositive {
				continue
			}
			t.Run(r.ID+"/"+tc.Case, func(t *testing.T) {
				work := t.TempDir()
				c := ruletest.NewCase("../../../rules", r, tc)
				if _, err := ruletest.Verify(t.Context(), set, c, work); err != nil {
					t.Fatalf("materialise: %v", err)
				}
				// A user-scope case has no repository tree to scan here.
				if _, err := os.Stat(filepath.Join(work, "acme-app")); errors.Is(err, fs.ErrNotExist) {
					return
				}
				res, err := engine.Scan(t.Context(), engine.Options{
					Paths: []string{filepath.Join(work, "acme-app")}, Scope: "repo",
					Home: filepath.Join(work, "home"), Rules: []*rules.Rule{r},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, n := range res.NotAssessed {
					if n.RuleID == r.ID && n.Reason == "rule_skipped" {
						t.Errorf("%s is rule_skipped in %s %s: the production path did not assess it", r.ID, n.Unit, n.Path)
					}
				}
			})
		}
	}
}
