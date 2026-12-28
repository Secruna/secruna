// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// token assembles a credential-shaped test value from parts, so that the
// repository holds no contiguous credential-shaped literal.
func token() string { return strings.Join([]string{"gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"}, "") }

func unknown(reason string) model.Value { return model.NewUnknown(reason, model.Loc{}) }

// val converts a Go literal into a model value: string, int, bool, nil,
// []any (list), []model.Member (map) or a model.Value itself.
func val(x any) model.Value {
	switch x := x.(type) {
	case model.Value:
		return x
	case string:
		return model.NewString(x, "", model.Loc{})
	case int:
		return model.NewInt(int64(x), model.Loc{})
	case bool:
		return model.NewBool(x, model.Loc{})
	case []any:
		items := make([]model.Value, len(x))
		for i, it := range x {
			items[i] = val(it)
		}
		return model.NewList(items, model.Loc{})
	case []model.Member:
		return model.NewMap(x, model.Loc{})
	}
	return model.NewNull(model.Loc{})
}

// fields builds map members from alternating keys and val literals.
func fields(kv ...any) []model.Member {
	out := make([]model.Member, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		key, _ := kv[i].(string)
		out = append(out, model.Member{Key: key, Value: val(kv[i+1])})
	}
	return out
}

func node(kind string, kv ...any) model.Node {
	return model.Node{
		Kind: kind, Unit: "repo", File: "settings.json", Scope: model.ScopeProject, Client: "claude-code",
		GitTracked: model.NewBool(true, model.Loc{}), Fields: fields(kv...),
	}
}

// rule returns a rule whose match is the given JSON.
func rule(t *testing.T, match string) *Rule {
	t.Helper()
	var m Match
	if err := json.Unmarshal([]byte(match), &m); err != nil {
		t.Fatalf("match %s: %v", match, err)
	}
	return &Rule{ID: "SCN-999", Match: m}
}

// where returns a rule over nodes of kind k with the given condition.
func where(t *testing.T, cond string) *Rule {
	t.Helper()
	return rule(t, `{"subject":{"kind":"k"},"where":`+cond+`}`)
}

// outcomeTri maps the outcome of a rule with one context to its truth value.
func outcomeTri(o Outcome) Tri {
	return map[Outcome]Tri{OutcomeMatch: True, OutcomeNoMatch: False}[o]
}

// ids returns the id field and the context of every hit.
func ids(res Result) []string {
	out := []string{}
	for _, h := range res.Hits {
		v, _ := h.Node.Root().Get("id")
		id, _ := v.Str()
		out = append(out, strings.TrimSpace(id+" "+h.Pointer+" "+h.EachKey))
	}
	return out
}

func check(t *testing.T, res Result, outcome Outcome, hits []string, records []NotAssessed) {
	t.Helper()
	if res.Outcome != outcome {
		t.Errorf("outcome = %d, want %d", res.Outcome, outcome)
	}
	if got := ids(res); !slices.Equal(got, hits) {
		t.Errorf("hits = %q, want %q", got, hits)
	}
	if !slices.Equal(res.NotAssessed, records) {
		t.Errorf("not assessed = %v, want %v", res.NotAssessed, records)
	}
}

// TestKleene prints and checks the truth tables of scan-engine §4.5 for
// one and for three operands, through Evaluate.
func TestKleene(t *testing.T) {
	t.Parallel()
	n := node("k", "t", true, "f", false, "u", unknown("git_state_unknown"))
	operand := map[rune]string{
		'T': `{"path":"/t","equals":true}`, 'F': `{"path":"/f","equals":true}`, 'U': `{"path":"/u","equals":true}`,
	}
	eval := func(comb string, ops ...rune) string {
		conds := make([]string, len(ops))
		for i, o := range ops {
			conds[i] = operand[o]
		}
		r := where(t, fmt.Sprintf(`{%q:[%s]}`, comb, strings.Join(conds, ",")))
		return outcomeTri(Evaluate(r, Unit{Nodes: []model.Node{n}}).Outcome).String()
	}
	const order = "TFU"
	// Rows in the order T, F, U and TTT, TTF, TTU, TFT, … UUU.
	want := map[string][2]string{
		"all_of":  {"TFU", "TFUFFFUFU" + "FFFFFFFFF" + "UFUFFFUFU"},
		"any_of":  {"TFU", "TTTTTTTTT" + "TTTTFUTUU" + "TTTTUUTUU"},
		"none_of": {"FTU", "FFFFFFFFF" + "FFFFTUFUU" + "FFFFUUFUU"},
	}
	for _, comb := range []string{"all_of", "any_of", "none_of"} {
		for i, a := range order {
			if got := eval(comb, a); got != string(want[comb][0][i]) {
				t.Errorf("%s(%c) = %s, want %c", comb, a, got, want[comb][0][i])
			}
		}
		row := 0
		for _, a := range order {
			for _, b := range order {
				for _, c := range order {
					got := eval(comb, a, b, c)
					t.Logf("%-7s %c %c %c = %s", comb, a, b, c, got)
					if got != string(want[comb][1][row]) {
						t.Errorf("%s(%c, %c, %c) = %s, want %c", comb, a, b, c, got, want[comb][1][row])
					}
					row++
				}
			}
		}
		// An empty clause is a load error; the evaluator returns F as a defence.
		if got := eval(comb); got != "F" {
			t.Errorf("%s() = %s, want F", comb, got)
		}
	}
}

// operatorNode has one field of every type, a probe, a reference and
// Unknown values.
func operatorNode() model.Node {
	return node("k",
		"s", "hello", "n", 5, "b", true, "z", nil, "e", "", "l", []any{"a", "b"},
		"m", fields("k", "v", "n", 7), "tok", token(), "ref", "${VAR}",
		"u", unknown("git_state_unknown"), "mu", fields("x", unknown("input_unparsed"), "y", "v"),
	)
}

func TestOperators(t *testing.T) {
	t.Parallel()
	n := operatorNode()
	if v, _ := n.Root().Get("tok"); !isProbe(v) {
		t.Fatal("the synthetic token was not detected; the fixture is wrong")
	}
	cases := map[Tri][]string{
		True: {
			`{"path":"/s","equals":"hello"}`, `{"path":"/n","equals":5}`, `{"path":"/n","equals":5.0}`,
			`{"path":"/b","equals":true}`, `{"path":"/z","equals":null}`, `{"path":"/mu/*","equals":"v"}`,
			`{"path":"/tok","equals":"<secret:github_token>"}`, `{"value":"/s","equals":"hello"}`,
			`{"path":"/s","not_equals":"other"}`, `{"path":"/n","not_equals":"5"}`, `{"path":"/absent","not_equals":"x"}`,
			`{"path":"/s","in":["a","hello"]}`, `{"path":"/n","in":[1,5]}`, `{"path":"/z","in":["a",null]}`,
			`{"path":"/s","not_in":["a","b"]}`, `{"path":"/absent","not_in":["a"]}`,
			`{"path":"/s","exists":true}`, `{"path":"/z","exists":true}`, `{"path":"/l/*","exists":true}`,
			`{"path":"/absent","exists":false}`, `{"path":"/l/5","exists":false}`, `{"path":"/mu/*","exists":true}`,
			`{"path":"/s","type":"string"}`, `{"path":"/tok","type":"string"}`, `{"path":"/n","type":"number"}`,
			`{"path":"/b","type":"boolean"}`, `{"path":"/z","type":"null"}`, `{"path":"/l","type":"array"}`,
			`{"path":"/m","type":"object"}`, `{"value":"","type":"object"}`,
			`{"path":"/tok","secret":true}`, `{"path":"/tok","secret":["anthropic_key","github_token"]}`,
			`{"path":"/ref","reference":true}`, `{"path":"/e","reference":true}`, `{"path":"/s","reference":false}`,
			`{"path":"/tok","reference":false}`,
		},
		False: {
			`{"path":"/s","equals":"Hello"}`, `{"path":"/n","equals":"5"}`, `{"path":"/n","equals":5.5}`,
			`{"path":"/absent","equals":"hello"}`, `{"path":"/tok","equals":"` + token() + `"}`,
			`{"path":"/s","not_equals":"hello"}`, `{"path":"/z","not_equals":null}`,
			`{"path":"/s","in":["a","b"]}`, `{"path":"/absent","in":["a"]}`, `{"path":"/s","not_in":["hello"]}`,
			`{"path":"/absent","exists":true}`, `{"path":"/s","exists":false}`,
			`{"path":"/n","type":"string"}`, `{"path":"/absent","type":"string"}`, `{"path":"/s","type":"object"}`,
			`{"path":"/tok","secret":["anthropic_key"]}`, `{"path":"/s","secret":true}`, `{"path":"/ref","secret":true}`,
			`{"path":"/absent","secret":true}`, `{"path":"/ref","reference":false}`, `{"path":"/s","reference":true}`,
			`{"path":"/tok","reference":true}`, `{"path":"/absent","reference":true}`, `{"path":"/absent","reference":false}`,
		},
		// An Unknown value, or an Unknown on the pointer path, is not assessed.
		Unknown: {
			`{"path":"/u","equals":"hello"}`, `{"path":"/u/deeper","equals":"hello"}`, `{"path":"/mu/x","equals":"v"}`,
			`{"path":"/mu/*","equals":"w"}`, `{"path":"/u","not_equals":"hello"}`, `{"path":"/u","in":["a"]}`,
			`{"path":"/u","not_in":["a"]}`, `{"path":"/u","exists":true}`, `{"path":"/u","exists":false}`,
			`{"path":"/u/deeper","exists":false}`, `{"path":"/mu/*","exists":false}`, `{"path":"/u","type":"string"}`,
			`{"path":"/u","secret":true}`, `{"path":"/u","reference":true}`, `{"path":"/u","reference":false}`,
			`{"path":"/**","equals":"nowhere"}`,
		},
	}
	for want, conds := range cases {
		for _, cond := range conds {
			res := Evaluate(where(t, cond), Unit{Nodes: []model.Node{n}})
			if got := outcomeTri(res.Outcome); got != want {
				t.Errorf("%s = %s, want %s", strings.ReplaceAll(cond, token(), "<token>"), got, want)
			}
		}
	}
}

// TestNotInAgreesWithNotEquals: not_in with one operand is not_equals on
// every value, the absent and the Unknown one included.
func TestNotInAgreesWithNotEquals(t *testing.T) {
	t.Parallel()
	u := Unit{Nodes: []model.Node{operatorNode()}}
	for ptr, want := range map[string]Tri{
		"/s": False, "/n": True, "/b": True, "/z": True, "/e": True, "/l": False, "/m": False, "/tok": True,
		"/absent": True, "/m/absent": True, "/u": Unknown, "/u/deeper": Unknown, "/mu/x": Unknown,
	} {
		for _, op := range []string{`"not_in":["hello"]`, `"not_equals":"hello"`} {
			cond := fmt.Sprintf(`{"path":%q,%s}`, ptr, op)
			if got := outcomeTri(Evaluate(where(t, cond), u).Outcome); got != want {
				t.Errorf("%s = %s, want %s", cond, got, want)
			}
		}
	}
}

func isProbe(v model.Value) bool {
	_, ok := v.Secret()
	return ok
}

// TestOperatorWrongTypeIsNoMatch: every operator is total (scan-engine
// §4.4); a value of the wrong type is no match, never an error or a match.
func TestOperatorWrongTypeIsNoMatch(t *testing.T) {
	t.Parallel()
	n := operatorNode()
	cases := []struct {
		operator string
		pointers []string
	}{
		{`"equals":"x"`, []string{"/l", "/m"}},
		{`"not_equals":"x"`, []string{"/l", "/m"}},
		{`"in":["x",1,null]`, []string{"/l", "/m"}},
		{`"not_in":["x"]`, []string{"/l", "/m"}},
		{`"type":"string"`, []string{"/n", "/b", "/z", "/l", "/m"}},
		{`"type":"number"`, []string{"/s", "/tok", "/b", "/z", "/l", "/m"}},
		{`"secret":true`, []string{"/n", "/b", "/z", "/l", "/m"}},
		{`"secret":["github_token"]`, []string{"/n", "/b", "/z", "/l", "/m"}},
		{`"reference":true`, []string{"/n", "/b", "/z", "/l", "/m"}},
		{`"reference":false`, []string{"/n", "/b", "/z", "/l", "/m"}},
	}
	for _, c := range cases {
		for _, p := range c.pointers {
			cond := fmt.Sprintf(`{"path":%q,%s}`, p, c.operator)
			res := Evaluate(where(t, cond), Unit{Nodes: []model.Node{n}})
			check(t, res, OutcomeNoMatch, []string{}, nil)
			if t.Failed() {
				t.Fatalf("failing case: %s", cond)
			}
		}
	}
}

func TestSubjectSelection(t *testing.T) {
	t.Parallel()
	c := node("hook", "id", "c", "event", unknown("input_unparsed"))
	c.File = "c.json"
	u := Unit{Nodes: []model.Node{
		node("hook", "id", "a", "event", "PreToolUse", "uses", fields("owner", "acme"), "n", 1),
		node("hook", "id", "b", "event", "Stop", "n", 2),
		c,
		node("settings", "id", "d", "event", "PreToolUse"),
		node("hook", "id", "e"),
	}}
	unassessed := []NotAssessed{{Path: "c.json", Reason: "input_unparsed"}}
	cases := []struct {
		subject string
		outcome Outcome
		hits    []string
		records []NotAssessed
	}{
		{`{"kind":"hook"}`, OutcomeMatch, []string{"a", "b", "c", "e"}, nil},
		{`{"kind":["settings","hook"]}`, OutcomeMatch, []string{"a", "b", "c", "d", "e"}, nil},
		{`{"kind":"workflow"}`, OutcomeNoMatch, []string{}, nil},
		// An Unknown filter field: the node is not selected and its file is not assessed.
		{`{"kind":"hook","filter":{"event":"PreToolUse"}}`, OutcomeMatch, []string{"a"}, unassessed},
		{`{"kind":"hook","filter":{"event":["Other","Stop"]}}`, OutcomeMatch, []string{"b"}, unassessed},
		{`{"kind":"hook","filter":{"event":"Nope"}}`, OutcomeNotAssessed, []string{}, unassessed},
		{`{"kind":"hook","filter":{"n":2}}`, OutcomeMatch, []string{"b"}, nil},
		// A dotted name addresses a nested field; an absent field is not equal.
		{`{"kind":"hook","filter":{"uses.owner":"acme"}}`, OutcomeMatch, []string{"a"}, nil},
		// Another filter entry already excludes the node: nothing depends on the Unknown.
		{`{"kind":"hook","filter":{"event":"PreToolUse","uses.owner":"zzz"}}`, OutcomeNoMatch, []string{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.subject, func(t *testing.T) {
			t.Parallel()
			check(t, Evaluate(rule(t, `{"subject":`+tc.subject+`}`), u), tc.outcome, tc.hits, tc.records)
		})
	}
}

func TestEachContexts(t *testing.T) {
	t.Parallel()
	u := Unit{Nodes: []model.Node{node("k", "id", "n",
		"env", fields("A", "1", "B", unknown("git_state_unknown"), "C", "3"),
		"args", []any{"x", "y"}, "url", "u")}}
	unassessed := []NotAssessed{{Path: "settings.json", Reason: "git_state_unknown"}}
	cases := []struct {
		name, match string
		outcome     Outcome
		hits        []string
		records     []NotAssessed
	}{
		{
			"pointer order then document order", `{"subject":{"kind":"k","each":["/args/*","/env/*","/url","/missing"]}}`,
			OutcomeMatch,
			[]string{"n /args/0 0", "n /args/1 1", "n /env/A A", "n /env/C C", "n /url url"},
			unassessed,
		},
		{
			"an Unknown context is not assessed", `{"subject":{"kind":"k","each":"/env/*"},"where":{"value":"","equals":"zzz"}}`,
			OutcomeNotAssessed,
			[]string{},
			unassessed,
		},
		{
			"each_key", `{"subject":{"kind":"k","each":"/env/*"},"where":{"each_key":true,"equals":"C"}}`,
			OutcomeMatch,
			[]string{"n /env/C C"},
			unassessed,
		},
		{
			"value and path", `{"subject":{"kind":"k","each":"/args/*"},"where":{"all_of":[{"value":"","in":["y"]},{"path":"/url","equals":"u"}]}}`,
			OutcomeMatch,
			[]string{"n /args/1 1"},
			nil,
		},
		{"no context", `{"subject":{"kind":"k","each":"/missing/*"}}`, OutcomeNoMatch, []string{}, nil},
		{
			"a value that two pointers resolve to is one context per pointer", `{"subject":{"kind":"k","each":["/args/1","/args/*"]}}`,
			OutcomeMatch,
			[]string{"n /args/1 1", "n /args/0 0", "n /args/1 1"},
			nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			check(t, Evaluate(rule(t, tc.match), u), tc.outcome, tc.hits, tc.records)
		})
	}
}

// TestContextsInDocumentOrder: the Unknown contexts of a pointer stand between
// its values in document order.
func TestContextsInDocumentOrder(t *testing.T) {
	t.Parallel()
	root := node("k", "env", fields("b/c", unknown("git_state_unknown"), "a", "1", "~", []any{"x", unknown("tree_truncated"), "y"}, "z", unknown(""))).Root()
	for _, tc := range []struct {
		each, want []string
	}{
		{[]string{"/env/*"}, []string{"/env/b~1c U git_state_unknown", "/env/a", "/env/~0", "/env/z U rule_skipped"}},
		{[]string{"/env/~0/*", "/env/*/*"}, []string{
			"/env/~0/0", "/env/~0/1 U tree_truncated", "/env/~0/2",
			"/env/b~1c U git_state_unknown", "/env/~0/0", "/env/~0/1 U tree_truncated", "/env/~0/2", "/env/z U rule_skipped",
		}},
	} {
		var got []string
		for _, c := range contextsOf(tc.each, root) {
			s := c.pointer
			if c.value.IsUnknown() {
				s += " U " + c.value.UnknownReason()
			}
			got = append(got, s)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("contextsOf(%q) = %q, want %q", tc.each, got, tc.want)
		}
	}

	// A value that ** resolves and whose children it cuts off is both a value
	// and an Unknown at one pointer; neither hides the other.
	v := val(fields("c", "x"))
	for range model.MaxWildcardDepth {
		v = val(fields("d", v))
	}
	deep := contextsOf([]string{"/d/**"}, node("k", "d", v).Root())
	n := len(deep)
	if n < 2 || deep[n-2].pointer != deep[n-1].pointer || deep[n-2].value.IsUnknown() || deep[n-1].value.UnknownReason() != reasonLimit {
		t.Errorf("/d/** built %d contexts; want the last two to be a value and its cut-off children at one pointer", n)
	}
}

// TestEachKeySecret: a member name that is itself a secret is compared like
// any other secret probe: in its redacted form, and not assessed by an
// operator that needs its text.
func TestEachKeySecret(t *testing.T) {
	t.Parallel()
	u := Unit{Nodes: []model.Node{node("k", "env", fields(token(), "1"))}}
	for cond, want := range map[string]Tri{
		`"equals":"<secret:github_token>"`: True, `"secret":true`: True, `"not_in":["A"]`: True,
		`"in":["A"]`: False, `"matches":"^A"`: Unknown, `"prefix":"A"`: Unknown,
	} {
		res := Evaluate(rule(t, `{"subject":{"kind":"k","each":"/env/*"},"where":{"each_key":true,`+cond+`}}`), u)
		if got := outcomeTri(res.Outcome); got != want {
			t.Errorf("each_key %s = %s, want %s", cond, got, want)
		}
	}
}

// TestDeepConditions: the loader bounds how deep conditions nest, and the
// evaluator decides the deepest rule of that size without a panic.
func TestDeepConditions(t *testing.T) {
	t.Parallel()
	const depth = 9000 // encoding/json refuses more than 10,000 levels
	cond := strings.Repeat(`{"all_of":[`, depth/2) + `{"path":"/s","equals":"hello"}` + strings.Repeat(`]}`, depth/2)
	check(t, Evaluate(where(t, cond), Unit{Nodes: []model.Node{node("k", "id", "n", "s", "hello")}}), OutcomeMatch, []string{"n"}, nil)
}

func TestContextLimit(t *testing.T) {
	t.Parallel()
	unit := func(n int) Unit {
		return Unit{Nodes: []model.Node{node("k", "items", slices.Repeat([]any{"x"}, n))}}
	}
	limit := []NotAssessed{{Path: "settings.json", Reason: "rule_limit_exceeded"}}
	each := `{"subject":{"kind":"k","each":"/items/*"}`

	res := Evaluate(rule(t, each+`}`), unit(MaxContexts+1))
	if res.Outcome != OutcomeMatch || len(res.Hits) != MaxContexts || !slices.Equal(res.NotAssessed, limit) {
		t.Errorf("over the limit: outcome %d, %d hits, %v", res.Outcome, len(res.Hits), res.NotAssessed)
	}
	// Without a match the unit is not assessed, never no match.
	check(t, Evaluate(rule(t, each+`,"where":{"value":"","equals":"y"}}`), unit(MaxContexts+1)), OutcomeNotAssessed, []string{}, limit)
	check(t, Evaluate(rule(t, each+`,"where":{"value":"","equals":"y"}}`), unit(MaxContexts)), OutcomeNoMatch, []string{}, nil)

	// One large node builds at most one context over the limit.
	root := unit(3 * MaxContexts).Nodes[0].Root()
	for _, each := range [][]string{{"/items/*"}, {"/items/*", "/items/*"}, {"/**"}} {
		if got := len(contextsOf(each, root)); got != MaxContexts+1 {
			t.Errorf("contextsOf(%v) built %d contexts, want %d", each, got, MaxContexts+1)
		}
	}
	// Invalid pointers also consume contexts; they cannot bypass the cap.
	if got := len(contextsOf(slices.Repeat([]string{"/~2"}, 2*MaxContexts), root)); got != MaxContexts+1 {
		t.Errorf("invalid pointers built %d contexts, want %d", got, MaxContexts+1)
	}
}

// TestWildcardDepthLimit: a value deeper than ** reaches is not assessed with
// rule_limit_exceeded, in each and in a predicate, never no match.
func TestWildcardDepthLimit(t *testing.T) {
	t.Parallel()
	// unit nests the member c under n segments named d.
	unit := func(n int) Unit {
		v := val(fields("c", "x"))
		for range n - 1 {
			v = val(fields("d", v))
		}
		return Unit{Nodes: []model.Node{node("k", "id", "n", "d", v)}}
	}
	limit := []NotAssessed{{Path: "settings.json", Reason: "rule_limit_exceeded"}}
	deepest := strings.Repeat("/d", model.MaxWildcardDepth) + "/c"
	for _, tc := range []struct{ name, match, hit string }{
		{"each", `{"subject":{"kind":"k","each":"/**/c"}}`, "n " + deepest + " c"},
		{"predicate", `{"subject":{"kind":"k"},"where":{"path":"/**/c","equals":"x"}}`, "n"},
		{"absent operator", `{"subject":{"kind":"k"},"where":{"none_of":[{"path":"/**/c","exists":false}]}}`, "n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := rule(t, tc.match)
			check(t, Evaluate(r, unit(model.MaxWildcardDepth)), OutcomeMatch, []string{tc.hit}, nil)
			check(t, Evaluate(r, unit(model.MaxWildcardDepth+1)), OutcomeNotAssessed, []string{}, limit)
		})
	}
}

// TestReasonAt: the reason of a reported Unknown pointer is the reason of the
// first Unknown on the path; a cut-off value is rule_limit_exceeded; a
// pointer that leads nowhere and an Unknown without a reason have no known
// cause.
func TestReasonAt(t *testing.T) {
	t.Parallel()
	root := node("k", "u", unknown("git_state_unknown"), "e", unknown(""), "l", []any{"a", unknown("tree_truncated")},
		"m", fields("x", "v")).Root()
	for ptr, want := range map[string]string{
		"/u": "git_state_unknown", "/u/deeper/still": "git_state_unknown", "/l/1": "tree_truncated",
		"/l/1/x": "tree_truncated", "/m": "rule_limit_exceeded", "/l/0": "rule_limit_exceeded",
		"/e": "rule_skipped", "/l/7": "rule_skipped", "/l/x": "rule_skipped", "/absent": "rule_skipped",
		"/m/absent": "rule_skipped",
	} {
		if got := reasonAt(root, ptr); got != want {
			t.Errorf("reasonAt(%q) = %q, want %q", ptr, got, want)
		}
	}
}

// TestUnsupportedIsNotAssessed: what this evaluator does not implement yet,
// and what the loader would have rejected, is not assessed, never no match.
func TestUnsupportedIsNotAssessed(t *testing.T) {
	t.Parallel()
	u := Unit{Nodes: []model.Node{operatorNode()}}
	matches := []string{
		`{"detector":"gha_taint"}`,
		`{"branches":[{"name":"a","subject":{"kind":"k"},"let":{"a":{"path":"/s","equals":"x"}}}]}`,
		`{"subject":{"kind":"k"},"let":{"a":{"path":"/s","equals":"x"}},"where":{"path":"/s","equals":"zzz"}}`,
	}
	for _, cond := range []string{
		// in_list on a name one letter off an embedded list: the lookup is exact.
		`{"path":"/s","in_list":"package_runner"}`, `{"path":"/s","equals":"HELLO","transform":"lower"}`,
		`{"path":"/s","equals":"zzz","every":true}`, `{"unit_has":{"subject":{"kind":"k"}}}`,
		`{"unit_lacks":{"subject":{"kind":"k"}}}`, `{"config":"a.b","equals":"x"}`, `{"scan":"/os","equals":"x"}`,
		`{"let":"a","equals":true}`, `{"evidence":"/x","equals":"x"}`, `{}`, `{"path":"/s"}`,
		`{"path":"/s","equals":"zzz","in":["zzz"]}`, `{"path":"/s","exists":"yes"}`, `{"path":"/s","in":"hello"}`,
		`{"path":"/s","equals":["hello"]}`, `{"path":"/s","type":"text"}`, `{"path":"/s","secret":false}`,
		`{"path":"/s","reference":"no"}`, `{"path":"no-slash","equals":"x"}`, `{"value":"/~2","equals":"x"}`,
		// in_list whose operand is not a list name.
		`{"all_of":[{"path":"/s","equals":"hello"},{"path":"/s","in_list":["package_runners"]}]}`,
		`{"path":"/s","in_list":""}`,
		`{"none_of":[{"path":"/s","in_list":"no_such_list"}]}`,
		// each_key outside an each context has no key to test.
		`{"each_key":true,"equals":"x"}`, `{"each_key":true,"not_equals":"x"}`,
		// Two sources: the evaluator does not choose one.
		`{"path":"/s","value":"/n","equals":"hello"}`, `{"path":"/s","value":"/n","equals":"zzz"}`,
		`{"value":"/s","each_key":true,"equals":"hello"}`,
		// A secret pattern name that is neither built in nor custom:<name>.
		`{"path":"/tok","secret":["github_tokn"]}`, `{"path":"/tok","secret":["github_token","nope"]}`,
		`{"path":"/tok","secret":["custom:"]}`,
		// A combinator mixed with another key drops nothing silently.
		`{"all_of":[{"path":"/s","equals":"hello"}],"none_of":[{"path":"/s","equals":"hello"}]}`,
		`{"none_of":[{"path":"/s","equals":"zzz"}],"path":"/s","equals":"hello"}`,
		`{"any_of":[{"path":"/s","equals":"hello"}],"path":"/s","equals":"zzz"}`,
		`{"all_of":[{"path":"/s","equals":"hello"}],"unit_lacks":{"subject":{"kind":"k"}}}`,
		`{"none_of":[{"any_of":[{"path":"/s","equals":"zzz"}],"all_of":[{"path":"/s","equals":"hello"}]}]}`,
	} {
		matches = append(matches, `{"subject":{"kind":"k"},"where":`+cond+`}`)
	}
	for _, m := range matches {
		res := Evaluate(rule(t, m), u)
		if res.Outcome != OutcomeNotAssessed || len(res.Hits) != 0 || len(res.NotAssessed) != 1 {
			t.Errorf("%s: outcome %d, %d hits, records %v; want not assessed with one record", m, res.Outcome, len(res.Hits), res.NotAssessed)
		}
	}
	if res := Evaluate(nil, u); res.Outcome != OutcomeNotAssessed || len(res.NotAssessed) != 1 {
		t.Errorf("nil rule: outcome %d, records %v", res.Outcome, res.NotAssessed)
	}
	// A selector without a kind selects nothing; that is not no match.
	for _, r := range []*Rule{{Match: Match{Selector: &Selector{}}}, rule(t, `{"subject":{"kind":[]}}`)} {
		check(t, Evaluate(r, u), OutcomeNotAssessed, []string{}, []NotAssessed{{Reason: "rule_skipped"}})
	}
	// Custom pattern names and every built-in name are accepted.
	for _, cond := range []string{`{"path":"/tok","secret":["custom:acme.key","github_token"]}`, `{"path":"/tok","secret":["private_key_pem"]}`} {
		if res := Evaluate(where(t, cond), u); res.Outcome == OutcomeNotAssessed {
			t.Errorf("%s: not assessed, want a decided outcome", cond)
		}
	}
	// Kleene logic still decides what does not depend on the unsupported part.
	decided := where(t, `{"any_of":[{"path":"/s","in_list":"no_such_list"},{"path":"/s","equals":"hello"}]}`)
	if res := Evaluate(decided, u); res.Outcome != OutcomeMatch {
		t.Errorf("any_of(unsupported, T): outcome %d, want match", res.Outcome)
	}
}

func TestEvaluateBranches(t *testing.T) {
	t.Parallel()
	r := rule(t, `{"branches":[
		{"name":"a","subject":{"kind":"k"},"where":{"path":"/x","equals":"yes"}},
		{"name":"b","subject":{"kind":"k"},"where":{"path":"/y","equals":"yes"}}
	]}`)
	for _, tt := range []struct {
		name    string
		unit    Unit
		out     Outcome
		hits    int
		records []NotAssessed
	}{
		{"match", Unit{Nodes: []model.Node{node("k", "x", "yes", "y", "yes")}}, OutcomeMatch, 2, nil},
		{"no-match", Unit{Nodes: []model.Node{node("k", "x", "no", "y", "no")}}, OutcomeNoMatch, 0, nil},
		{"no-subject", Unit{}, OutcomeNoMatch, 0, nil},
		{"unknown", Unit{Nodes: []model.Node{node("k", "x", unknown("input_unparsed"), "y", "no")}}, OutcomeNotAssessed, 0, []NotAssessed{{Path: "settings.json", Reason: "input_unparsed"}}},
		{"mixed", Unit{Nodes: []model.Node{node("k", "x", "yes", "y", unknown("input_unparsed"))}}, OutcomeMatch, 1, []NotAssessed{{Path: "settings.json", Reason: "input_unparsed"}}},
		{"unparsed", Unit{Unparsed: []UnparsedFile{{Path: "settings.json", Kinds: []string{"k"}}}}, OutcomeNotAssessed, 0, []NotAssessed{{Path: "settings.json", Reason: "input_unparsed"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(r, tt.unit)
			if got.Outcome != tt.out || len(got.Hits) != tt.hits || !slices.Equal(got.NotAssessed, tt.records) {
				t.Errorf("outcome=%v hits=%d not assessed=%v; want %v, %d, %v", got.Outcome, len(got.Hits), got.NotAssessed, tt.out, tt.hits, tt.records)
			}
		})
	}
	r.Requires = &Requires{Inputs: []string{"git_index"}}
	check(t, Evaluate(r, Unit{Nodes: []model.Node{node("k", "x", "yes")}}), OutcomeNotAssessed, nil, []NotAssessed{{Reason: "git_state_unknown"}})
}

// TestProductionBranchRules lists the built-in rules
// with branches that production evaluates. Every other branch rule stays
// rule_skipped (lets or scoring beyond defaults). A rule that joins this list
// needs its golden cases run through the CLI as in
// internal/cli/copilot_setup_test.go, because production evidence comes from
// engine.Build and the golden harness's from Plan.Fields.
func TestProductionBranchRules(t *testing.T) {
	t.Parallel()
	var c Catalogue
	all, err := c.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var live, skipped []string
	for _, r := range all {
		if len(r.Match.Branches) == 0 {
			continue
		}
		res := Evaluate(r, Unit{})
		if slices.Equal(res.NotAssessed, []NotAssessed{{Reason: reasonUnsupported}}) {
			skipped = append(skipped, r.ID)
			continue
		}
		live = append(live, r.ID)
	}
	// SCN-706: internal/cli TestScanSCN706 runs its golden cases.
	if want := []string{"SCN-403", "SCN-404", "SCN-706"}; !slices.Equal(want, live) {
		t.Errorf("branch rules evaluated in production: got %v, want %v", live, want)
	}
	t.Logf("live=%v rule_skipped=%v", live, skipped)
}

func TestBranchScoringRequiresPlanContext(t *testing.T) {
	t.Parallel()
	for _, severity := range []Severity{
		{Cases: []SeverityCase{{}}},
		{Modifiers: []string{"git_tracked"}},
		{CombinedWith: []Combination{{}}},
	} {
		r := rule(t, `{"branches":[{"name":"a","subject":{"kind":"k"}}]}`)
		r.Severity = severity
		for _, u := range []Unit{{}, {Nodes: []model.Node{node("k")}}} {
			check(t, Evaluate(r, u), OutcomeNotAssessed, nil, []NotAssessed{{Reason: "rule_skipped"}})
		}
	}
}

func TestNotAssessedRecords(t *testing.T) {
	t.Parallel()
	mk := func(file string, tracked model.Value) model.Node {
		n := node("k", "x", unknown("requires_permission"))
		n.File, n.GitTracked = file, tracked
		return n
	}
	u := Unit{Nodes: []model.Node{
		mk("a.json", unknown("git_state_unknown")), mk("a.json", unknown("git_state_unknown")),
		mk("b.json", model.Value{}), mk("a.json", model.NewBool(false, model.Loc{})),
	}}
	// One record per path and reason, in model order; the reason is that of
	// the first Unknown operand; an Unknown without a reason has no known
	// cause and is rule_skipped, never a claim that a file did not parse.
	res := Evaluate(where(t, `{"all_of":[{"path":"/git_tracked","equals":true},{"path":"/x","equals":1}]}`), u)
	check(t, res, OutcomeNotAssessed, []string{}, []NotAssessed{
		{Path: "a.json", Reason: "git_state_unknown"}, {Path: "b.json", Reason: "rule_skipped"},
	})
	res = Evaluate(where(t, `{"any_of":[{"path":"/x","equals":1},{"path":"/git_tracked","equals":true}]}`), u)
	check(t, res, OutcomeNotAssessed, []string{}, []NotAssessed{{Path: "a.json", Reason: "requires_permission"}, {Path: "b.json", Reason: "requires_permission"}})
}

// mcpUnit builds the unit of one .mcp.json file the way the model builder of
// scan-engine §3.4 will: one mcp_server node per entry, or, when the file
// does not parse, the record of the node kinds it would have produced.
func mcpUnit(t *testing.T, data string) Unit {
	t.Helper()
	const file = ".mcp.json"
	var doc struct {
		Servers map[string]struct {
			Command string            `json:"command"`
			Args    []any             `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		return Unit{Unparsed: []UnparsedFile{{Path: file, Kinds: []string{"mcp_server"}}}}
	}
	var u Unit
	for _, name := range slices.Sorted(maps.Keys(doc.Servers)) {
		s := doc.Servers[name]
		var env []model.Member
		for _, k := range slices.Sorted(maps.Keys(s.Env)) {
			env = append(env, model.Member{Key: k, Value: model.NewString(s.Env[k], k, model.Loc{})})
		}
		n := node("mcp_server", "id", name, "name", name, "server", name, "command", s.Command, "args", s.Args, "env", env)
		n.File = file
		u.Nodes = append(u.Nodes, n)
	}
	return u
}

// skeleton returns the .mcp.json of a shared skeleton fixture with its secret
// template replaced by the synthetic token.
func skeleton(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/fixtures/skeleton/" + name + "/dot-mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "{{secret:github_token:1}}", token())
}

// TestSCN501OnSkeletonFixture evaluates the built-in rule SCN-501 on the
// skeleton fixture, and on its counterpart that does not parse.
func TestSCN501OnSkeletonFixture(t *testing.T) {
	t.Parallel()
	all, err := new(Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *Rule) bool { return r.ID == "SCN-501" })
	if i < 0 {
		t.Fatal("SCN-501 is not in the catalogue")
	}
	scn501, parsed := all[i], mcpUnit(t, skeleton(t, "mcp-claude"))
	// Nodes are in name order: docs, files (a reference), tracker (the token).
	if len(parsed.Nodes) != 3 {
		t.Fatalf("fixture nodes = %d, want 3", len(parsed.Nodes))
	}
	reference := parsed.Nodes[1]
	if ref, err := model.Resolve(reference.Root(), "/env/LINEAR_API_KEY"); err != nil || len(ref.Hits) != 1 {
		t.Fatal("the second fixture node has no reference to test")
	}
	unparsed := []NotAssessed{{Path: ".mcp.json", Reason: "input_unparsed"}}

	t.Run("one match for the templated token", func(t *testing.T) {
		t.Parallel()
		res := Evaluate(scn501, parsed)
		check(t, res, OutcomeMatch, []string{"tracker /env/GITHUB_TOKEN GITHUB_TOKEN"}, nil)
		if len(res.Hits) == 1 && !isProbe(res.Hits[0].Value) {
			t.Error("the value of the hit is not a secret probe")
		}
		if out := fmt.Sprintf("%v %+v %#v", res, res, res); strings.Contains(out, token()) {
			t.Error("the formatted result reveals the token")
		}
	})
	t.Run("no match for the reference", func(t *testing.T) {
		t.Parallel()
		check(t, Evaluate(scn501, Unit{Nodes: []model.Node{reference}}), OutcomeNoMatch, []string{}, nil)
	})
	t.Run("unparsed file is not assessed", func(t *testing.T) {
		t.Parallel()
		u := mcpUnit(t, skeleton(t, "mcp-claude-unparsable"))
		if len(u.Unparsed) != 1 {
			t.Fatal("the unparsable fixture parsed")
		}
		res := Evaluate(scn501, u)
		check(t, res, OutcomeNotAssessed, []string{}, unparsed)
		if res.Outcome == OutcomeNoMatch {
			t.Error("an unparsed input reads as no match")
		}
	})
	t.Run("unparsed file beside a match", func(t *testing.T) {
		t.Parallel()
		u := Unit{Nodes: parsed.Nodes, Unparsed: []UnparsedFile{{Path: ".mcp.json", Kinds: []string{"mcp_server"}}}}
		check(t, Evaluate(scn501, u), OutcomeMatch, []string{"tracker /env/GITHUB_TOKEN GITHUB_TOKEN"}, unparsed)
	})
	t.Run("unparsed file of another kind", func(t *testing.T) {
		t.Parallel()
		u := Unit{Unparsed: []UnparsedFile{{Path: ".github/workflows/ci.yml", Kinds: []string{"workflow", "job", "step"}}}}
		check(t, Evaluate(scn501, u), OutcomeNoMatch, []string{}, nil)
	})
}

func TestEvaluateRequiresMissing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		req    Requires
		reason string
	}{
		{"scope", Requires{Scopes: []string{"repo"}}, "scope_not_scanned"},
		{"flag", Requires{Flags: []string{"mcp_introspect"}}, "requires_flag"},
		{"git index", Requires{Inputs: []string{"git_index"}}, "git_state_unknown"},
		{"lock", Requires{Inputs: []string{"lock"}}, "rule_skipped"},
		{"codeowners", Requires{Inputs: []string{"codeowners"}}, "rule_skipped"},
		{"feed", Requires{Inputs: []string{"feed"}}, "rule_skipped"},
		{"filesystem", Requires{Inputs: []string{"local_filesystem"}}, "unsupported_in_mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := where(t, `{"path":"/x","equals":true}`)
			r.Requires = &tc.req
			for _, u := range []Unit{{}, {Nodes: []model.Node{node("k", "x", true)}}} {
				check(t, Evaluate(r, u), OutcomeNotAssessed, []string{}, []NotAssessed{{Reason: tc.reason}})
			}
		})
	}
}

func TestEvaluateRequiresSatisfied(t *testing.T) {
	r := where(t, `{"path":"/x","equals":true}`)
	r.Requires = &Requires{Scopes: []string{"repo"}, Flags: []string{"mcp_introspect"}, Inputs: []string{"git_index"}}
	u := Unit{Nodes: []model.Node{node("k", "id", "n", "x", true)}, Facts: Facts{
		Scopes: []string{"repo"}, Flags: []string{"mcp_introspect"}, Inputs: []string{"git_index"},
	}}
	check(t, Evaluate(r, u), OutcomeMatch, []string{"n"}, nil)
	u.Nodes = nil
	check(t, Evaluate(r, u), OutcomeNoMatch, []string{}, nil)
}
