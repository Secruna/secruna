// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestConfigChanged checks the config_changed detector of SCN-710
// (scan-engine §4.12, §10.1; ADR 0021): one hit per --config-changed path,
// sorted and without duplicates, whose subject is the unit header node; no
// path is no hit; a unit without its header node is not assessed, never "no
// finding".
func TestConfigChanged(t *testing.T) {
	t.Parallel()
	d, ok := rules.BuiltinDetectors().Lookup("config_changed")
	if !ok {
		t.Fatal("config_changed is not a built-in detector")
	}
	if err := d.CheckParams(map[string]any{"x": 1}, rules.DataLists{}); err == nil {
		t.Error("CheckParams accepted a param")
	}
	if err := d.CheckParams(map[string]any{}, rules.DataLists{}); err != nil {
		t.Errorf("CheckParams: %v", err)
	}

	other := model.Node{Kind: "hook", Unit: "u1", File: ".claude/settings.json"}
	unit := model.Node{Kind: "unit", Unit: "u1"}
	hit := func(subject int, path string) rules.DetectHit {
		return rules.DetectHit{
			Subject: subject, Location: rules.Location{Path: path},
			Evidence: map[string]model.Value{"path": model.NewString(path, "", model.Loc{})},
		}
	}
	for _, tc := range []struct {
		name    string
		nodes   []model.Node
		changed []string
		want    rules.DetectOutput
	}{
		{"no path", []model.Node{unit}, nil, rules.DetectOutput{}},
		{
			"sorted and once each",
			[]model.Node{other, unit},
			[]string{".secruna/scan.yaml", ".secruna/baseline.json", ".secruna/scan.yaml"},
			rules.DetectOutput{Hits: []rules.DetectHit{hit(1, ".secruna/baseline.json"), hit(1, ".secruna/scan.yaml")}},
		},
		{
			"no unit node",
			[]model.Node{other},
			[]string{".secruna/scan.yaml"},
			rules.DetectOutput{Unassessed: []rules.Unassessed{{Reason: "rule_skipped", Detail: "no unit node"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := d.Detect(t.Context(), rules.DetectInput{Unit: "u1", Nodes: model.NewIndex(tc.nodes...), ConfigChanged: tc.changed})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got, cmp.Comparer(func(a, b model.Value) bool {
				x, _ := a.Str()
				y, _ := b.Str()
				return x == y
			})); diff != "" {
				t.Errorf("Detect (-want +got):\n%s", diff)
			}
		})
	}
}
