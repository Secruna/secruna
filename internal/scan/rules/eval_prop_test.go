// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// gen draws random models and rules from a fixed seed.
type gen struct{ r *rand.Rand }

func (g gen) pick(xs ...string) string { return xs[g.r.IntN(len(xs))] }

// value returns a random model value of at most the given depth; unknownPct
// is the chance in percent that a position holds Unknown.
func (g gen) value(depth, unknownPct int) model.Value {
	if g.r.IntN(100) < unknownPct {
		return unknown(g.pick("", "input_unparsed", "git_state_unknown"))
	}
	switch k := g.r.IntN(9); {
	case k == 0:
		return val(nil)
	case k == 1:
		return val(g.r.IntN(2) == 0)
	case k == 2:
		return val(g.r.IntN(3))
	case k <= 5 || depth == 0:
		return val(g.pick("a", "b", "", "hello", "${VAR}", token()))
	case k <= 7:
		items := make([]model.Value, g.r.IntN(4))
		for i := range items {
			items[i] = g.value(depth-1, unknownPct)
		}
		return model.NewList(items, model.Loc{})
	}
	var members []model.Member
	for _, key := range []string{"a", "b", "c"} {
		if g.r.IntN(2) == 0 {
			members = append(members, model.Member{Key: key, Value: g.value(depth-1, unknownPct)})
		}
	}
	return val(members)
}

func (g gen) unit(unknownPct int) Unit {
	var u Unit
	for range 1 + g.r.IntN(3) {
		n := node(g.pick("k", "k", "other"))
		n.File = g.pick("one.json", "two.json")
		if g.r.IntN(100) < unknownPct {
			n.GitTracked = model.Value{}
		}
		n.Fields = g.value(3, unknownPct).Members() // none when the value is not a map
		for _, key := range []string{"a", "b"} {
			// Keys stay unique, as a model builder makes them.
			if !slices.ContainsFunc(n.Fields, func(m model.Member) bool { return m.Key == key }) {
				n.Fields = append(n.Fields, model.Member{Key: key, Value: g.value(2, unknownPct)})
			}
		}
		u.Nodes = append(u.Nodes, n)
	}
	if g.r.IntN(10) == 0 {
		u.Unparsed = []UnparsedFile{{Path: "broken.json", Kinds: []string{g.pick("k", "other")}}}
	}
	return u
}

// refine replaces every Unknown in v by a value without Unknown, or drops
// the map member that holds it: one of the inputs the Unknown stands for.
func (g gen) refine(v model.Value) model.Value {
	switch v.Kind() {
	case model.KindUnknown:
		return g.value(g.r.IntN(3), 0)
	case model.KindList:
		items := v.Items()
		for i, it := range items {
			items[i] = g.refine(it)
		}
		return model.NewList(items, v.Loc())
	case model.KindMap:
		var members []model.Member
		for _, mb := range v.Members() {
			if mb.Value.IsUnknown() && g.r.IntN(3) == 0 {
				continue
			}
			members = append(members, model.Member{Key: mb.Key, Value: g.refine(mb.Value)})
		}
		return model.NewMap(members, v.Loc())
	case model.KindNull, model.KindBool, model.KindInt, model.KindString:
	}
	return v
}

// refineUnit refines every node, and now and then a file that failed to
// parse: it parses after all and yields zero to two nodes of its kinds.
func (g gen) refineUnit(u Unit) (Unit, bool) {
	out, changed := Unit{}, false
	for _, n := range u.Nodes {
		before := fmt.Sprint(n)
		if n.GitTracked.IsUnknown() {
			n.GitTracked = val(g.r.IntN(2) == 0)
		}
		n.Fields = g.refine(val(n.Fields)).Members()
		changed = changed || before != fmt.Sprint(n)
		out.Nodes = append(out.Nodes, n)
	}
	for _, f := range u.Unparsed {
		if g.r.IntN(2) == 0 {
			out.Unparsed = append(out.Unparsed, f)
			continue
		}
		changed = true
		for range g.r.IntN(3) {
			n := node(g.pick(f.Kinds...))
			n.File = f.Path
			n.Fields = g.value(3, 0).Members()
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out, changed
}

func (g gen) pointer() string {
	return g.pick("", "/a", "/b", "/c", "/a/a", "/a/b", "/a/*", "/*", "/**", "/a/0", "/*/b", "/**/a", "/git_tracked", "/zz")
}

func (g gen) cond(depth int) string {
	if depth > 0 && g.r.IntN(3) == 0 {
		parts := make([]string, g.r.IntN(4)) // an empty clause now and then
		for i := range parts {
			parts[i] = g.cond(depth - 1)
		}
		return fmt.Sprintf(`{%q:[%s]}`, g.pick("all_of", "any_of", "none_of"), strings.Join(parts, ","))
	}
	source := g.pick(`"path":`, `"path":`, `"value":`) + strconv.Quote(g.pointer())
	if g.r.IntN(12) == 0 {
		source = `"each_key":true`
	}
	return "{" + source + "," + g.pick(
		`"equals":"a"`, `"equals":1`, `"equals":true`, `"equals":null`, `"not_equals":"a"`, `"not_equals":0`,
		`"in":["a","b",1]`, `"not_in":["a",null]`, `"exists":true`, `"exists":false`, `"type":"string"`,
		`"type":"number"`, `"type":"boolean"`, `"type":"null"`, `"type":"array"`, `"type":"object"`,
		`"secret":true`, `"secret":["github_token"]`, `"reference":true`, `"reference":false`,
		// Not implemented or malformed: not assessed, and never a panic.
		`"in_list":"a"`, `"equals":"a","transform":"lower"`, `"equals":"a","every":true`, `"equals":[1]`, `"in":7`,
	) + "}"
}

func (g gen) match() string {
	subject := `"kind":` + g.pick(`"k"`, `["k","other"]`)
	if g.r.IntN(2) == 0 {
		subject += `,"each":[` + strconv.Quote(g.pointer()) + `,"/b/*"]`
	}
	if g.r.IntN(5) == 0 {
		subject += `,"filter":{` + g.pick(`"a":"a"`, `"a.b":["a",1]`, `"a":"a","b":1`) + `}`
	}
	return `{"subject":{` + subject + `},"where":` + g.cond(3) + `}`
}

// evaluate is Evaluate with a panic turned into a test failure that names
// the input.
func evaluate(t *testing.T, r *Rule, u Unit, what string) Result {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("Evaluate panicked on %s: %v", what, p)
		}
	}()
	res := Evaluate(r, u)
	// The outcome follows from the hits and the records (scan-engine §4.5).
	want := OutcomeNoMatch
	switch {
	case len(res.Hits) > 0:
		want = OutcomeMatch
	case len(res.NotAssessed) > 0:
		want = OutcomeNotAssessed
	}
	if res.Outcome != want {
		t.Fatalf("%s: outcome %d with %d hits and %d records", what, res.Outcome, len(res.Hits), len(res.NotAssessed))
	}
	return res
}

// TestEvalProperty: for random rules and random models with Unknown values,
// evaluation never panics, and an outcome of match or no match does not
// depend on an Unknown input: it stays the same whatever the Unknown values
// turn out to be. An outcome that could change must be not assessed.
func TestEvalProperty(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(12, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	const rounds, refinements = 4000, 6
	var outcomes [3]int
	refined := 0
	for round := range rounds {
		match := g.match()
		what := "round " + strconv.Itoa(round) + ": " + match
		r, u := rule(t, match), g.unit(20)
		res := evaluate(t, r, u, what)
		outcomes[res.Outcome]++
		if res.Outcome == OutcomeNotAssessed {
			continue
		}
		for range refinements {
			concrete, changed := g.refineUnit(u)
			if changed {
				refined++
			}
			if got := evaluate(t, r, concrete, what).Outcome; got != res.Outcome {
				t.Fatalf("%s\nunit %v\noutcome %d became %d on %v: it depended on an Unknown input", what, u.Nodes, res.Outcome, got, concrete.Nodes)
			}
		}
	}
	t.Logf("outcomes: %d not assessed, %d no match, %d match; %d refinements of a decided outcome", outcomes[0], outcomes[1], outcomes[2], refined)
	if min(outcomes[0], outcomes[1], outcomes[2]) < rounds/20 || refined < rounds/4 {
		t.Errorf("the generator is degenerate: outcomes %v, %d refinements", outcomes, refined)
	}
}

// TestEvalNeverPanicsOnHostileRules feeds rule values that the loader would
// reject: every one is not assessed, none panics.
func TestEvalNeverPanicsOnHostileRules(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(13, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	path := "/a"
	raws := []Raw{{}, Raw(`{`), Raw(`nul`), Raw(`"x`), Raw(`[[1]]`), Raw(`{"a":1}`), Raw(`[1] 2`), Raw("\xff")}
	set := []func(*Condition, Raw){
		func(c *Condition, r Raw) { c.Equals = r }, func(c *Condition, r Raw) { c.NotEquals = r },
		func(c *Condition, r Raw) { c.In = r }, func(c *Condition, r Raw) { c.NotIn = r },
		func(c *Condition, r Raw) { c.Exists = r }, func(c *Condition, r Raw) { c.Type = r },
		func(c *Condition, r Raw) { c.Secret = r }, func(c *Condition, r Raw) { c.Reference = r },
	}
	for round := range 2000 {
		c := Condition{Path: &path}
		set[g.r.IntN(len(set))](&c, raws[g.r.IntN(len(raws))])
		r := &Rule{Match: Match{Selector: &Selector{Subject: Subject{Kind: OneOrMany{Values: []string{"k"}}}, Where: &c}}}
		u := g.unit(20)
		u.Nodes = append(u.Nodes, node("k", "a", "a"))
		what := fmt.Sprintf("hostile round %d", round)
		if res := evaluate(t, r, u, what); res.Outcome != OutcomeNotAssessed {
			t.Fatalf("%s: outcome %d for a malformed operand, want not assessed", what, res.Outcome)
		}
	}
	long := strings.Repeat("/a", model.MaxPointerSegments+1)
	k := OneOrMany{Values: []string{"k"}}
	for i, r := range []*Rule{
		nil,
		{},
		{Match: Match{Selector: &Selector{}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k, Each: OneOrMany{Values: []string{"a", long, "/~"}}}}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k, Filter: map[string]Raw{"a": Raw(`{`), "": nil}}}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k}, Where: &Condition{Path: &long, Equals: Raw(`1`)}}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k}, Where: &Condition{EachKey: true, Equals: Raw(`"x"`)}}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k}, Where: &Condition{EachKey: true, NotEquals: Raw(`"x"`)}}}},
		{Match: Match{Selector: &Selector{Subject: Subject{Kind: k}, Where: &Condition{
			AllOf: []Condition{{Path: &path, Equals: Raw(`"a"`)}}, NoneOf: []Condition{{Path: &path, Equals: Raw(`"a"`)}},
		}}}},
	} {
		// Every one is not assessed, not only "not match".
		if res := evaluate(t, r, Unit{Nodes: []model.Node{node("k", "a", "a")}}, "hostile rule"); res.Outcome != OutcomeNotAssessed {
			t.Errorf("hostile rule %d %+v: outcome %d, want not assessed", i, r, res.Outcome)
		}
	}
}

func TestRefinementShapes(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(17, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	r := rule(t, `{"subject":{"kind":"k"}}`)
	u := Unit{Unparsed: []UnparsedFile{{Path: "broken.json", Kinds: []string{"k"}}}}
	if got := Evaluate(r, u).Outcome; got != OutcomeNotAssessed {
		t.Fatalf("unparsed input = %d, want not assessed", got)
	}
	var counts [3]int
	emptyList, nonemptyList := false, false
	for range 256 {
		refined, changed := g.refineUnit(u)
		if changed {
			counts[len(refined.Nodes)]++
			want := OutcomeNoMatch
			if len(refined.Nodes) > 0 {
				want = OutcomeMatch
			}
			if got := Evaluate(r, refined).Outcome; got != want || len(refined.Unparsed) != 0 {
				t.Fatalf("refined file: outcome %d, want %d; %d unparsed", got, want, len(refined.Unparsed))
			}
			for _, n := range refined.Nodes {
				if n.File != "broken.json" || n.Kind != "k" {
					t.Fatal("refinement changed file identity or kind")
				}
			}
		}
		// A whole Unknown may resolve to an empty list. A known list's
		// Unknown slot must retain its position: deletion would shift the
		// already known values, rather than refine missing information.
		v := g.refine(unknown(reasonUnparsed))
		if v.Kind() == model.KindList {
			emptyList = emptyList || v.Len() == 0
			nonemptyList = nonemptyList || v.Len() > 0
		}
		known := g.refine(val([]any{unknown(reasonUnparsed), "known"})).Items()
		if len(known) != 2 || known[0].IsUnknown() {
			t.Fatal("refinement removed a known slot or retained Unknown")
		}
		if s, _ := known[1].Str(); s != "known" {
			t.Fatal("refinement shifted a known list item")
		}
	}
	if min(counts[0], counts[1], counts[2]) == 0 || !emptyList || !nonemptyList {
		t.Fatalf("missing refinement shapes: nodes %v, empty/nonempty lists %t/%t", counts, emptyList, nonemptyList)
	}
}

func seedEvalRefinement(f *testing.F) {
	for _, seed := range []uint64{0, 1, 12, 17, 2026} {
		addEvaluationSeed(f, evaluationFuzzInput{Seed: seed})
	}
}

func checkEvalRefinement(t *testing.T, seed uint64) {
	t.Helper()
	g := gen{rand.New(rand.NewPCG(seed, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	r, u := rule(t, g.match()), g.unit(30)
	res := evaluate(t, r, u, "generated rule")
	for range 6 {
		concrete, _ := g.refineUnit(u)
		got := evaluate(t, r, concrete, "refined input")
		if res.Outcome != OutcomeNotAssessed && got.Outcome != res.Outcome {
			t.Fatalf("decided outcome %d became %d after refinement", res.Outcome, got.Outcome)
		}
	}
	// Include a condition guaranteed to depend on unavailable input,
	// even when the generated rule above happens to be decided.
	condition := `{"path":"/a/0","exists":true}`
	for range g.r.IntN(8) {
		condition = fmt.Sprintf(`{%q:[%s]}`, g.pick("all_of", "any_of", "none_of"), condition)
	}
	u = Unit{Nodes: []model.Node{node("k", "a", unknown(reasonUnparsed))}}
	res = evaluate(t, where(t, condition), u, "unknown ancestor")
	if res.Outcome != OutcomeNotAssessed || !slices.Equal(res.NotAssessed, []NotAssessed{{Path: "settings.json", Reason: reasonUnparsed}}) {
		t.Fatalf("unknown ancestor: outcome %d, records %v", res.Outcome, res.NotAssessed)
	}
}
