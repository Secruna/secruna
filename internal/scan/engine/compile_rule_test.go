// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestCompileRuleGiven: compileRule compiles the rule it is given. Every
// built-in rule compiles, whatever the order of its let bindings, and a copy
// that differs from its embedded source is compiled from the copy.
func TestCompileRuleGiven(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set {
		if _, err := compileRule(r); err != nil {
			t.Errorf("%s: %v", r.ID, err)
		}
		if r.ID != "SCN-605" {
			continue
		}
		changed := *r
		changed.Title = "Changed title"
		p, err := compileRule(&changed)
		if err != nil {
			t.Fatal(err)
		}
		if p.Rule.Title != changed.Title {
			t.Errorf("title = %q, want that of the rule given", p.Rule.Title)
		}
	}
}

// TestCompileRuleLetOrder: a struct does not keep the source order of its let
// bindings. A binding that refers to one later in name order is an error,
// never a plan that evaluates differently.
func TestCompileRuleLetOrder(t *testing.T) {
	r := accessRuleSet(t)[0]
	for _, tc := range []struct {
		name, refers, bound string
		want                error
	}{
		{"earlier", "b", "a", nil},
		{"later", "a", "b", rules.ErrLetRef},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := *r
			changed.Match = rules.Match{Selector: &rules.Selector{
				Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{"step"}}},
				Let: map[string]rules.Condition{
					tc.bound:  {Path: new("/is_agent"), Equals: rules.Raw("true")},
					tc.refers: {Let: tc.bound, Equals: rules.Raw("true")},
				},
			}}
			if _, err := compileRule(&changed); !errors.Is(err, tc.want) {
				t.Errorf("compileRule error = %v, want %v", err, tc.want)
			}
		})
	}
}
