// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"testing"
	"time"

	builtin "github.com/secruna/secruna/rules"
	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

// FuzzRuleFile is the rule-file target of scan-engine §13.4:
// random rule YAML yields either a load error or a complete plan, never both,
// never neither and never a panic, within one second per input and with the
// heap below 300 MB after it. The seeds are the built-in rule files and a few
// malformed documents. Each input also exercises evaluator refinement and
// exact numeric comparison (scan-engine §4.4–4.5).
func FuzzRuleFile(f *testing.F) {
	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		f.Fatalf("no built-in rule files to seed from: %v", err)
	}

	for _, name := range names {
		data, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			f.Fatalf("read %s: %v", name, err)
		}

		f.Add(data)
	}

	for _, seed := range []string{
		"", "{}", "[]", "schema: secruna.rule/v1\n", "a: &x [*x]\n", string(aliasBomb()), "--- a\n--- b\n", "a: {b: [c, {d: e}]}\n",
		"schema: secruna.rule/v1\nid: SCN-999\nmatch: {let: {a: {path: /x, equals: 1}}}\n",
	} {
		f.Add([]byte(seed))
	}

	seedEvalRefinement(f)
	seedExactNumberComparison(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		type result struct {
			plan *Plan
			err  error
		}

		done := make(chan result, 1)

		go func() {
			plan, err := Compile(data)
			done <- result{plan, err}
		}()

		var r result

		// A watchdog, not a measurement after the fact: a Compile that hangs
		// fails here after one second instead of at the fuzz timeout.
		select {
		case r = <-done:
		case <-time.After(time.Second):
			t.Fatal("Compile did not return within one second")
		}

		fuzzbound.CheckHeap(t)

		switch {
		case r.err != nil && r.plan != nil:
			t.Fatal("Compile returned a plan and an error") // the error can quote the input, and the log is public
		case r.err != nil && r.err.Error() == "":
			t.Fatal("Compile returned an error without a message")
		case r.err == nil:
			if problem := incomplete(r.plan); problem != "" {
				t.Fatalf("Compile returned no error and an incomplete plan: %s", problem)
			}
		}
		var encoded [32]byte
		copy(encoded[:], data)
		var input evaluationFuzzInput
		if _, err := binary.Decode(encoded[:], binary.LittleEndian, &input); err != nil {
			t.Fatal(err)
		}
		checkEvalRefinement(t, input.Seed)
		checkExactNumberComparison(t, input.Value, input.Coefficient, input.Exponent)
	})
}

// evaluationFuzzInput keeps independent mutable inputs for both properties.
// Short inputs are zero-padded; longer inputs still reach the rule parser whole.
type evaluationFuzzInput struct {
	Seed                         uint64
	Value, Coefficient, Exponent int64
}

func addEvaluationSeed(f *testing.F, input evaluationFuzzInput) {
	f.Helper()
	var encoded [32]byte
	if _, err := binary.Encode(encoded[:], binary.LittleEndian, input); err != nil {
		f.Fatal(err)
	}
	f.Add(encoded[:])
}

// incomplete names what a plan without a load error lacks, or returns "": a
// rule, one selector per match selector and branch in file order, and for
// each selector every let binding exactly once.
func incomplete(p *Plan) string {
	if p == nil || p.Rule == nil {
		return "no rule"
	}

	var want []planSelector
	if p.Rule.Match.Selector != nil {
		want = append(want, planSelector{sel: p.Rule.Match.Selector})
	}
	for i := range p.Rule.Match.Branches {
		b := &p.Rule.Match.Branches[i]
		want = append(want, planSelector{branch: b.Name, sel: &b.Selector})
	}

	if len(p.selectors) != len(want) {
		return fmt.Sprintf("%d selectors for %d in the rule", len(p.selectors), len(want))
	}

	for i, s := range p.selectors {
		if s.sel == nil {
			return fmt.Sprintf("selector %d is nil", i)
		}
		if s.sel != want[i].sel || s.branch != want[i].branch {
			return fmt.Sprintf("selector %d does not match the rule", i)
		}

		if len(s.lets) != len(s.sel.Let) {
			return fmt.Sprintf("selector %d has %d let names for %d bindings", i, len(s.lets), len(s.sel.Let))
		}

		seen := make(map[string]bool, len(s.lets))
		for j, name := range s.lets {
			if _, ok := s.sel.Let[name]; !ok {
				return fmt.Sprintf("selector %d names an unbound let at %d", i, j)
			}
			if seen[name] {
				return fmt.Sprintf("selector %d repeats a let at %d", i, j)
			}
			seen[name] = true
		}
	}

	return ""
}

func TestIncompletePlan(t *testing.T) {
	t.Parallel()

	sel := &Selector{Let: map[string]Condition{"a": {}, "b": {}}}
	rule := &Rule{Match: Match{Selector: sel}}
	branches := &Rule{Match: Match{Branches: []Branch{{Name: "first"}, {Name: "second"}}}}
	first := planSelector{branch: "first", sel: &branches.Match.Branches[0].Selector}
	second := planSelector{branch: "second", sel: &branches.Match.Branches[1].Selector}

	for _, tc := range []struct {
		name string
		plan *Plan
		ok   bool
	}{
		{"nil plan", nil, false},
		{"no rule", &Plan{}, false},
		{"missing selector", &Plan{Rule: rule}, false},
		{"complete selector", &Plan{Rule: rule, selectors: []planSelector{{sel: sel, lets: []string{"a", "b"}}}}, true},
		{"duplicate let", &Plan{Rule: rule, selectors: []planSelector{{sel: sel, lets: []string{"a", "a"}}}}, false},
		{"unbound let", &Plan{Rule: rule, selectors: []planSelector{{sel: sel, lets: []string{"a", "c"}}}}, false},
		{"unrelated selector", &Plan{Rule: rule, selectors: []planSelector{{sel: &Selector{}}}}, false},
		{"complete branches", &Plan{Rule: branches, selectors: []planSelector{first, second}}, true},
		{"reordered branches", &Plan{Rule: branches, selectors: []planSelector{second, first}}, false},
		{"duplicate branch", &Plan{Rule: branches, selectors: []planSelector{first, first}}, false},
		{"wrong branch name", &Plan{Rule: branches, selectors: []planSelector{{branch: "other", sel: first.sel}, second}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := incomplete(tc.plan); (got == "") != tc.ok {
				t.Errorf("incomplete = %q; want complete %t", got, tc.ok)
			}
		})
	}
}
