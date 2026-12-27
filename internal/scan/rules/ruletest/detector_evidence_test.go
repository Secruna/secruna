// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// missingEvidence returns, in name order, the report.evidence fields of r
// with from: detector that evidence has no entry for. The finding would show
// them as null, as if the detector had judged the value unknown.
func missingEvidence(r *rules.Rule, evidence map[string]model.Value) []string {
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(r.Report.Evidence)) {
		if _, ok := evidence[name]; !ok && r.Report.Evidence[name].From == "detector" {
			missing = append(missing, name)
		}
	}
	return missing
}

// TestDetectorEvidenceKeys: in the true_positive cases of every built-in
// detector rule, each hit has an entry for every evidence field that the rule
// takes from the detector. A rule whose cases yield no hit fails, because
// then nothing was compared.
func TestDetectorEvidenceKeys(t *testing.T) {
	t.Parallel()
	plans, err := builtinPlans()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, p := range plans {
		if p.Rule.Match.Detector == "" {
			continue
		}
		checked++
		t.Run(p.Rule.ID, func(t *testing.T) {
			t.Parallel()
			hits := 0
			for _, tc := range p.Rule.Tests {
				if tc.Kind != KindTruePositive {
					continue
				}
				for _, h := range detectorHits(t, p, tc) {
					hits++
					if missing := missingEvidence(p.Rule, h.Evidence); len(missing) > 0 {
						t.Errorf("%s: hit at %s has no evidence %v", tc.Case, h.Location.Path, missing)
					}
				}
			}
			if hits == 0 {
				t.Error("no true_positive case yields a hit")
			}
		})
	}
	if checked == 0 {
		t.Fatal("no built-in detector rule")
	}
}

// detectorHits runs p on the case tc and returns its detector hits.
func detectorHits(t *testing.T, p *rules.Plan, tc rules.Test) []rules.DetectHit {
	t.Helper()
	c := NewCase(filepath.Join("..", "..", "..", "..", "rules"), p.Rule, tc)
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if _, err := materialise(c.Dir, c.Seed, work, cfg); err != nil {
		t.Fatal(err)
	}
	units, err := scanUnits(t.Context(), work, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var users *model.Index
	for _, cu := range units {
		if cu.unit.ID == userUnit {
			users = model.NewIndex(model.NewIndex(cu.unit.Nodes...).ByKind("mcp_server")...)
		}
	}
	var out []rules.DetectHit
	for _, cu := range units {
		if cu.unit.ID != userUnit {
			cu.unit.UserNodes = users
		}
		for _, h := range p.Evaluate(cu.unit, cu.env).Hits {
			if h.Detector == nil {
				t.Fatalf("%s: a hit without its detector output", tc.Case)
			}
			out = append(out, *h.Detector)
		}
	}
	return out
}

// TestMissingEvidence is the negative control of TestDetectorEvidenceKeys:
// an absent entry is reported, an entry that is Unknown and a field from
// another source are not.
func TestMissingEvidence(t *testing.T) {
	r := &rules.Rule{}
	r.Report.Evidence = map[string]rules.Evidence{
		"server": {From: "detector"}, "tool": {From: "detector"}, "field": {From: "detector"}, "value": {From: "value"},
	}
	got := missingEvidence(r, map[string]model.Value{"tool": {}})
	if want := []string{"field", "server"}; !slices.Equal(got, want) {
		t.Errorf("missingEvidence = %v; want %v", got, want)
	}
}
