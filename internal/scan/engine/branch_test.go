// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestBranchEvidence(t *testing.T) {
	t.Parallel()
	for _, branch := range []string{"permissions", "github-env", "inline-mcp", ""} {
		t.Run(branch, func(t *testing.T) {
			r := scn501Rule(t)
			r.Report.Evidence = map[string]rules.Evidence{"category": {From: "branch"}}
			r.Report.Message = "Matched {{category}}"
			r.Report.Fingerprint = nil
			raws := mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(0)), "", "\n"))
			for i := range raws {
				raws[i].Branch = branch
			}
			got, err := Build(r, raws)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("findings = %d, want 1", len(got))
			}
			p := &rules.Plan{Rule: r}
			groups := p.Aggregate([]rules.PlanHit{{Hit: raws[0].Hit, Branch: branch}}, rules.Env{})
			if d := cmp.Diff(p.Fields(groups[0], nil), got[0].Evidence); d != "" {
				t.Errorf("branch evidence (-plan +engine): %s", d)
			}
			if got[0].Message != "Matched "+branch || got[0].Location.Path != ".mcp.json" {
				t.Fatalf("message/location = %q / %v", got[0].Message, got[0].Location)
			}
		})
	}
	// Branch text passes through the same redaction and truncation as other sources.
	raw := Raw{Branch: token(0)}
	got, err := evidence(map[string]rules.Evidence{"category": {From: "branch"}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := got["category"].(string); !ok || windows(s, raw.Branch, 8) {
		t.Fatal("branch evidence was not redacted")
	}
}

// TestPathEvidenceOfSeveralValues: a path: pointer that reaches several values
// gives all of them, as rules.Plan.Fields does, and not only the first; one
// that also reaches an Unknown gives null, so that a partial list does not
// look complete.
func TestPathEvidenceOfSeveralValues(t *testing.T) {
	t.Parallel()
	loc := model.Loc{}
	text := func(s string) model.Value { return model.NewString(s, "", loc) }
	for _, tc := range []struct {
		name  string
		items []model.Value
		want  any
	}{
		{"none", nil, nil},
		{"one", []model.Value{text("X")}, "X"},
		{"several", []model.Value{text("X"), text("Y")}, []any{"X", "Y"}},
		{"unknown", []model.Value{text("X"), model.NewUnknown("input_unparsed", loc)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &rules.Rule{Report: rules.Report{Evidence: map[string]rules.Evidence{"names": {From: "path:/names/*"}}}}
			hit := rules.Hit{Node: model.Node{Kind: "step", Fields: []model.Member{{Key: "names", Value: model.NewList(tc.items, loc)}}}}
			got, err := evidence(r.Report.Evidence, Raw{Hit: hit})
			if err != nil {
				t.Fatal(err)
			}
			if d := cmp.Diff(map[string]any{"names": tc.want}, got); d != "" {
				t.Errorf("evidence (-want +got): %s", d)
			}
			plan := &rules.Plan{Rule: r}
			groups := plan.Aggregate([]rules.PlanHit{{Hit: hit}}, rules.Env{})
			if d := cmp.Diff(plan.Fields(groups[0], nil), got); d != "" {
				t.Errorf("evidence (-plan +engine): %s", d)
			}
		})
	}
}

func TestBranchKeysEvidence(t *testing.T) {
	t.Parallel()
	loc := model.Loc{}
	for _, value := range []model.Value{
		model.NewMap([]model.Member{{Key: "z"}, {Key: "acme"}}, loc),
		model.NewMap([]model.Member{{Key: token(0)}, {Key: "long-name"}}, loc),
		model.NewMap(nil, loc), model.NewList(nil, loc), model.NewNull(loc),
		model.NewUnknown("input_unparsed", loc),
	} {
		for _, limit := range []int{4, 512} {
			r := &rules.Rule{Report: rules.Report{Evidence: map[string]rules.Evidence{"names": {From: "value", Fn: "keys", MaxLength: limit}}}}
			hit := rules.PlanHit{Hit: rules.Hit{Value: value}, Branch: "inline-mcp"}
			plan := &rules.Plan{Rule: r}
			groups := plan.Aggregate([]rules.PlanHit{hit}, rules.Env{})
			want := plan.Fields(groups[0], nil)
			got, err := evidence(r.Report.Evidence, Raw{Hit: hit.Hit, Branch: hit.Branch})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("keys evidence (-plan +engine): %s", diff)
			}
		}
	}
}
