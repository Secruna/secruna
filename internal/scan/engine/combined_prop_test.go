// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// genUnit generates the rules and the step 1 to 4 findings of one unit:
// up to five rules, each with random combined_with entries over the other
// rules (reciprocal and cyclic ones included), and findings on a handful of
// servers and files, some of them managed.
func genUnit(rng *rand.Rand) []Scored {
	n := 2 + rng.IntN(4)
	rs := make([]*rules.Rule, n)
	for i := range rs {
		r := &rules.Rule{ID: fmt.Sprintf("SCN-%03d", i+1), Confidence: "high", Severity: rules.Severity{Default: severities()[rng.IntN(5)]}}
		for j := range n {
			if j == i || rng.IntN(2) == 0 {
				continue
			}
			cw := rules.Combination{Rule: fmt.Sprintf("SCN-%03d", j+1), Within: []string{"unit", "file", "server"}[rng.IntN(3)]}
			if rng.IntN(2) == 0 {
				cw.Raise = 1 + rng.IntN(2)
			} else {
				cw.Severity = severities()[rng.IntN(5)]
			}
			r.Severity.CombinedWith = append(r.Severity.CombinedWith, cw)
		}
		rs[i] = r
	}
	var out []Scored
	for k := range 1 + rng.IntN(8) {
		r := rs[rng.IntN(n)]
		scope := []string{"project", "project", "user", "managed"}[rng.IntN(4)]
		f := testFinding(r, fmt.Sprintf("%02d", k), scope, nil)
		f.Location.Path = []string{".mcp.json", ".claude/settings.json"}[rng.IntN(2)]
		s, err := Score(Input{Finding: f, Rule: r, Group: Group{Server: []string{"github", "docs", ""}[rng.IntN(3)]}})
		if err != nil {
			panic(err) // generated rules are valid; a failure here is a test defect
		}
		out = append(out, s)
	}
	return out
}

// oracle is step 5 written from the text of scan-engine §4.6: each
// finding is raised only by the entries of its own rule, from its own step
// 4 severity, over the findings of steps 1 to 4. It never looks at a raised
// severity, so it cannot chain.
func oracle(fs []Scored) map[string]string {
	rank := func(s string) int { return slices.Index(severities(), s) }
	out := map[string]string{}
	for _, f := range fs {
		sev := f.Finding.Severity
		for _, cw := range f.rule.Severity.CombinedWith {
			if f.pinned {
				break
			}
			hit := slices.ContainsFunc(fs, func(g Scored) bool {
				if g.Finding.ID == f.Finding.ID || g.Finding.RuleID != cw.Rule || g.Finding.Unit != f.Finding.Unit {
					return false
				}
				switch cw.Within {
				case "file":
					return g.Finding.Location.Path == f.Finding.Location.Path
				case "server":
					return f.group.Server != "" && g.group.Server == f.group.Server && g.Finding.Client == f.Finding.Client
				}
				return true
			})
			if !hit {
				continue
			}
			if cw.Raise > 0 {
				sev = severities()[min(rank(sev)+cw.Raise, 4)]
			} else if rank(cw.Severity) > rank(sev) {
				sev = cw.Severity
			}
		}
		out[f.Finding.ID] = sev
	}
	return out
}

// TestCombinedRuleOrderProperty: the final severities, modifiers and
// related[] do not depend on the order in which the rules ran (the findings
// are shuffled), and every final severity is the one of the non-chaining
// oracle (scan-engine §4.6 step 5, NFR-0.10).
func TestCombinedRuleOrderProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(54, 46)) //nolint:gosec // fixed seed: a reproducible generator, not a secret
	for iter := range 500 {
		fs := genUnit(rng)
		first, err := Combine(fs)
		if err != nil {
			t.Fatalf("iteration %d: Combine: %v", iter, err)
		}
		want := oracle(fs)
		for i, f := range first {
			if f.ID != fs[i].Finding.ID {
				t.Fatalf("iteration %d: output order differs from input order", iter)
			}
			if f.Severity != want[f.ID] {
				t.Fatalf("iteration %d: %s %s = %s; the non-chaining oracle says %s", iter, f.RuleID, f.ID, f.Severity, want[f.ID])
			}
		}
		ref := map[string]Final{}
		for _, f := range first {
			ref[f.ID] = f
		}
		for range 5 {
			shuffled := slices.Clone(fs)
			rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
			again, err := Combine(shuffled)
			if err != nil {
				t.Fatalf("iteration %d: Combine: %v", iter, err)
			}
			for _, f := range again {
				if !reflect.DeepEqual(f, ref[f.ID]) {
					t.Fatalf("iteration %d: %s differs after shuffling the rule order:\n got %+v\nwant %+v", iter, f.ID, f, ref[f.ID])
				}
			}
		}
	}
}
