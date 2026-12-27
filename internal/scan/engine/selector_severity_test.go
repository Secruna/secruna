// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSelectorRuleSeverityOrder: a selector rule that needs no compiled plan
// goes through the whole severity order, as detector and plan rules do: the
// cases, git_tracked, user_scope, the managed scope, and the confidence cap of
// a subject from a shell-parse fallback. A hit that changes nothing records no
// severity_modifiers.
func TestSelectorRuleSeverityOrder(t *testing.T) {
	t.Parallel()

	base := mcpRaws(t, scn501Rule(t), ".mcp.json", render(skeletonDoc(token(1)), "", "\n"))[0].Hit.Node
	node := func(scope model.Scope, tracked, fallback bool) model.Node {
		n := base
		n.Scope, n.GitTracked = scope, model.NewBool(tracked, model.Loc{})
		n.Fields = append(slices.Clone(n.Fields), model.Member{Key: "parse_fallback", Value: model.NewBool(fallback, model.Loc{})})

		return n
	}

	project, user, managed := model.ScopeProject, model.ScopeUser, model.ScopeManaged

	for _, tc := range []struct {
		name       string
		node       model.Node
		modifiers  []string
		managed    string
		noCases    bool
		severity   string
		confidence string
		applied    []string
	}{
		{name: "unchanged", node: node(project, false, false), severity: "high", confidence: "high"},
		{name: "case", node: node(project, true, false), severity: "critical", confidence: "high", applied: []string{"case:tracked"}},
		{name: "case and git_tracked at the cap", node: node(project, true, false), modifiers: []string{"git_tracked"}, severity: "critical", confidence: "high", applied: []string{"case:tracked"}},
		{name: "git_tracked", node: node(project, true, false), noCases: true, modifiers: []string{"git_tracked"}, severity: "critical", confidence: "high", applied: []string{"git_tracked"}},
		{name: "user_scope", node: node(user, false, false), modifiers: []string{"user_scope"}, severity: "medium", confidence: "high", applied: []string{"user_scope"}},
		{name: "managed scope", node: node(managed, false, false), managed: "info", severity: "info", confidence: "high", applied: []string{"managed_scope"}},
		{name: "managed scope by default", node: node(managed, false, false), severity: "info", confidence: "high", applied: []string{"managed_scope"}},
		{name: "managed scope kept", node: node(managed, false, false), managed: "keep", severity: "high", confidence: "high"},
		{name: "parse fallback", node: node(project, false, true), severity: "high", confidence: "medium"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := *scn501Rule(t)
			r.Severity.Modifiers, r.Severity.ManagedScope = tc.modifiers, tc.managed
			if tc.noCases {
				r.Severity.Cases = nil
			}

			if planOnly(&r) {
				t.Fatal("the rule runs on its plan, not on the selector path")
			}

			fs, na, err := runRule(t.Context(), &r, acme, rules.Unit{Nodes: []model.Node{tc.node}})
			if err != nil || len(na) != 0 || len(fs) != 1 {
				t.Fatalf("runRule = %d findings, %v not assessed, %v; want 1 finding", len(fs), na, err)
			}

			if fs[0].Severity != tc.severity || fs[0].Confidence != tc.confidence {
				t.Errorf("severity %s, confidence %s; want %s, %s", fs[0].Severity, fs[0].Confidence, tc.severity, tc.confidence)
			}

			ev := map[string]json.RawMessage{}
			if err := json.Unmarshal(fs[0].Evidence, &ev); err != nil {
				t.Fatal(err)
			}

			raw, present := ev[evidenceModifiers]
			if present != (len(tc.applied) > 0) {
				t.Errorf("severity_modifiers present = %v: %s", present, raw)
			}

			var mods []Modifier
			if present {
				if err := json.Unmarshal(raw, &mods); err != nil {
					t.Fatal(err)
				}
			}

			var names []string
			for _, m := range mods {
				names = append(names, m.Modifier)
			}

			if !slices.Equal(names, tc.applied) {
				t.Errorf("modifiers = %v, want %v", names, tc.applied)
			}
		})
	}
}
