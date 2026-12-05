// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"reflect"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestConditionNestingKnown: hasJoin walks all_of, any_of and none_of and
// stops at unit_has and unit_lacks. Every field of rules.Condition that can
// hold another condition must be one of these, so that a new nesting form
// fails here until hasJoin walks it instead of leaving a join rule_skipped.
func TestConditionNestingKnown(t *testing.T) {
	walked := []string{"AllOf", "AnyOf", "NoneOf", "UnitHas", "UnitLacks"}
	ct := reflect.TypeFor[rules.Condition]()
	for i := range ct.NumField() {
		f := ct.Field(i)
		if holdsCondition(f.Type, ct, map[reflect.Type]bool{}) && !slices.Contains(walked, f.Name) {
			t.Errorf("rules.Condition.%s can hold a condition that hasJoin does not walk", f.Name)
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
