// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"reflect"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestScorePlanOnlyPredicates: a selector rule whose where, at any depth, uses
// a transform, every or a scan fact is skipped by rules.EvaluateContext, so
// scoreRule runs it on its plan and reports the finding. A source that was not
// provided (config) stays not assessed on the plan, never no match.
func TestScorePlanOnlyPredicates(t *testing.T) {
	name, root, every := "/name", "", true
	for _, tc := range []struct {
		name string
		cond rules.Condition
		want int
	}{
		{"transform", rules.Condition{Path: &name, Transform: "length", GT: rules.Raw(`0`)}, 1},
		{"every", rules.Condition{Value: &root, Every: &every, Type: rules.Raw(`"string"`)}, 1},
		{"scan fact", rules.Condition{Scan: "/environment", Equals: rules.Raw(`"host"`)}, 1},
		{"config not provided", rules.Condition{Config: "trusted_hosts", Exists: rules.Raw(`true`)}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scn501Rule(t)
			node := mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(1)), "", "\n"))[0].Hit.Node
			sel := *r.Match.Selector
			sel.Where = &rules.Condition{AllOf: []rules.Condition{*sel.Where, {AnyOf: []rules.Condition{tc.cond}}}}
			r.Match.Selector = &sel
			ru := rules.Unit{ID: acme, Nodes: []model.Node{node}, Scan: model.NewMap([]model.Member{
				{Key: "environment", Value: model.NewString("host", "", model.Loc{})},
			}, model.Loc{})}

			skipped := []rules.NotAssessed{{Path: ".mcp.json", Reason: "rule_skipped"}}
			if diff := cmp.Diff(skipped, rules.EvaluateContext(t.Context(), r, ru).NotAssessed); diff != "" {
				t.Fatalf("rules.EvaluateContext no longer skips the predicate (-want +got):\n%s", diff)
			}
			if !planOnly(r) {
				t.Error("planOnly = false, want true")
			}

			got, na, err := scoreRule(t.Context(), r, acme, ru, model.Value{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.want {
				t.Errorf("%d findings, want %d", len(got), tc.want)
			}
			if assessed := len(na) == 0; assessed != (tc.want > 0) {
				t.Errorf("not assessed records %v, with %d findings wanted", na, tc.want)
			}
		})
	}
}

// TestConditionNestingKnown: needsPlan walks all_of, any_of and none_of and
// stops at unit_has and unit_lacks. Every field of rules.Condition that can
// hold another condition must be one of these, so that a new nesting form
// fails here until needsPlan walks it instead of leaving a join rule_skipped.
func TestConditionNestingKnown(t *testing.T) {
	walked := []string{"AllOf", "AnyOf", "NoneOf", "UnitHas", "UnitLacks"}
	ct := reflect.TypeFor[rules.Condition]()
	for i := range ct.NumField() {
		f := ct.Field(i)
		if holdsCondition(f.Type, ct, map[reflect.Type]bool{}) && !slices.Contains(walked, f.Name) {
			t.Errorf("rules.Condition.%s can hold a condition that needsPlan does not walk", f.Name)
		}
	}
	// The guard itself: a struct with a condition behind a pointer is caught.
	type wrapped struct{ Not *rules.Condition }
	if !holdsCondition(reflect.TypeFor[wrapped](), ct, map[reflect.Type]bool{}) {
		t.Error("holdsCondition missed a condition behind a pointer")
	}
}

// holdsCondition reports whether a value of type t can contain a value of
// type c.
func holdsCondition(t, c reflect.Type, seen map[reflect.Type]bool) bool {
	if t == c {
		return true
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	k := t.Kind()
	if k == reflect.Pointer || k == reflect.Slice || k == reflect.Array {
		return holdsCondition(t.Elem(), c, seen)
	}
	if k == reflect.Map {
		return holdsCondition(t.Key(), c, seen) || holdsCondition(t.Elem(), c, seen)
	}
	if k == reflect.Struct {
		for i := range t.NumField() {
			if holdsCondition(t.Field(i).Type, c, seen) {
				return true
			}
		}
	}
	return false
}

// TestPlanOnlyJoins: a selector rule runs on its plan when a join sits at
// any depth of its where or anywhere in a let binding; a requires block keeps
// it with rules.EvaluateContext.
func TestPlanOnlyJoins(t *testing.T) {
	join := rules.Condition{UnitLacks: &rules.UnitQuery{}}
	path := ""
	plain := rules.Condition{Path: &path}
	deep := rules.Condition{AllOf: []rules.Condition{plain, {AnyOf: []rules.Condition{plain, {NoneOf: []rules.Condition{join}}}}}}

	for _, tc := range []struct {
		name     string
		where    *rules.Condition
		let      map[string]rules.Condition
		requires bool
		want     bool
	}{
		{"no where", nil, nil, false, false},
		{"plain where", &plain, nil, false, false},
		{"join at the top", &join, nil, false, true},
		{"join three levels down", &deep, nil, false, true},
		{"join in a let binding", &plain, map[string]rules.Condition{"owned": join}, false, true},
		{"join with a requires block", &deep, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &rules.Rule{Match: rules.Match{Selector: &rules.Selector{Where: tc.where, Let: tc.let}}}
			if tc.requires {
				r.Requires = &rules.Requires{Flags: []string{"detect_versions"}}
			}
			if got := planOnly(r); got != tc.want {
				t.Errorf("planOnly = %v, want %v", got, tc.want)
			}
		})
	}
}
