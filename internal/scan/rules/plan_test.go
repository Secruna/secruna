// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// header is everything a rule file needs besides match and report.
const header = `schema: secruna.rule/v1
id: SCN-999
version: 1
title: Test rule
target: mcp
priority: must
release: scan-0.1
asi: [ASI02]
confidence: high
severity: {default: medium}
description: {checks: what the rule checks, rationale: why the rule matters, false_positives: none known}
remediation: change the setting
references: [{title: reference, url: "https://example.com/", kind: vendor}]
tests: [{case: tp-1-case, kind: true_positive, description: a case}]
`

// ruleFile returns a rule file with the given match (and report, when body
// has one).
func ruleFile(body string) []byte {
	if !strings.Contains(body, "report:") {
		body += "\nreport: {message: message, evidence: {}}"
	}
	return []byte(header + body)
}

func plan(t *testing.T, body string) *Plan {
	t.Helper()
	p, err := Compile(ruleFile(body))
	if err != nil {
		t.Fatalf("Compile: %v\n%s", err, body)
	}
	return p
}

// wherePlan is a plan over mcp_server nodes with the given condition.
func wherePlan(t *testing.T, cond string) *Plan {
	t.Helper()
	return plan(t, "match: {subject: {kind: mcp_server}, where: "+cond+"}")
}

func condition(t *testing.T, doc string) *Condition {
	t.Helper()
	var c Condition
	if err := json.Unmarshal([]byte(doc), &c); err != nil {
		t.Fatalf("condition %s: %v", doc, err)
	}
	return &c
}

// planHits returns branch:id and the pointer of every hit.
func planHits(res PlanResult) []string {
	out := []string{}
	for _, h := range res.Hits {
		v, _ := h.Node.Root().Get("id")
		id, _ := v.Str()
		out = append(out, strings.TrimSpace(h.Branch+":"+id+" "+h.Pointer))
	}
	return out
}

func checkPlan(t *testing.T, what string, res PlanResult, outcome Outcome, hits []string, records []NotAssessed) {
	t.Helper()
	if res.Outcome != outcome {
		t.Errorf("%s: outcome = %d, want %d (records %v)", what, res.Outcome, outcome, res.NotAssessed)
	}
	if got := planHits(res); hits != nil && !slices.Equal(got, hits) {
		t.Errorf("%s: hits = %q, want %q", what, got, hits)
	}
	if records != nil && !slices.Equal(res.NotAssessed, records) {
		t.Errorf("%s: not assessed = %v, want %v", what, res.NotAssessed, records)
	}
}

func unitOf(nodes ...model.Node) Unit { return Unit{Nodes: nodes} }

// TestLets: bindings are evaluated in file order, which here is not name
// order, and are usable by later lets and by where; the hit records them.
func TestLets(t *testing.T) {
	t.Parallel()
	p := plan(t, `match:
  subject: {kind: mcp_server}
  let:
    z: {path: /x, equals: 1}
    a: {all_of: [{let: z, equals: true}, {path: /y, equals: 2}]}
    m: {let: a, equals: false}
  where: {let: a, equals: true}`)
	res := p.Evaluate(unitOf(
		node("mcp_server", "id", "both", "x", 1, "y", 2), node("mcp_server", "id", "one", "x", 1, "y", 3),
		node("mcp_server", "id", "unknown", "x", unknown("requires_permission"), "y", 2),
	), Env{})
	checkPlan(t, "lets", res, OutcomeMatch, []string{":both"}, []NotAssessed{{Path: "settings.json", Reason: "requires_permission"}})
	if len(res.Hits) != 1 {
		t.Fatalf("%d hits", len(res.Hits))
	}
	if want := map[string]Tri{"z": True, "a": True, "m": False}; !maps.Equal(res.Hits[0].Lets, want) {
		t.Errorf("lets = %v, want %v", res.Hits[0].Lets, want)
	}
}

// TestLetReferenceMustPointToAnEarlierBinding: acceptance criterion 5. The
// accepted case binds b before a, so an order by name would reject it.
func TestLetReferenceMustPointToAnEarlierBinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, match string
		ok          bool
	}{
		{"earlier", `{subject: {kind: step}, let: {b: {path: /x, equals: 1}, a: {let: b, equals: true}}, where: {let: a, equals: true}}`, true},
		{"later", `{subject: {kind: step}, let: {a: {let: b, equals: true}, b: {path: /x, equals: 1}}}`, false},
		{"itself", `{subject: {kind: step}, let: {a: {let: a, equals: true}}}`, false},
		{"nested later", `{subject: {kind: step}, let: {a: {any_of: [{none_of: [{let: b, equals: true}]}]}, b: {path: /x, equals: 1}}}`, false},
		{"undefined in where", `{subject: {kind: step}, where: {let: nope, equals: true}}`, false},
		{"later in a branch", `{branches: [{name: one, subject: {kind: step}, let: {a: {let: b, equals: true}, b: {path: /x, equals: 1}}}]}`, false},
		{"binding of another branch", `{branches: [{name: one, subject: {kind: step}, let: {a: {path: /x, equals: 1}}}, {name: two, subject: {kind: step}, where: {let: a, equals: true}}]}`, false},
		{"inside a join", `{subject: {kind: step}, let: {a: {path: /x, equals: 1}}, where: {unit_has: {subject: {kind: step}, where: {let: a, equals: true}}}}`, false},
	} {
		_, err := Compile(ruleFile("match: " + tc.match))
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrLetRef) {
			t.Errorf("%s: Compile error = %v, accepted = %t", tc.name, err, tc.ok)
		}
	}
}

// TestSourcesRejectedAtLoad: each_key is the last segment of an each
// context, so a selector or join without each cannot use it, and scan takes
// only the four facts of scan-engine §4.3.
func TestSourcesRejectedAtLoad(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, match string
		ok          bool
	}{
		{"each_key with each", `{subject: {kind: step, each: [/env/*]}, where: {each_key: true, not_equals: x}}`, true},
		{"each_key without each", `{subject: {kind: step}, where: {each_key: true, not_equals: x}}`, false},
		{"each_key in a let without each", `{subject: {kind: step}, let: {a: {none_of: [{each_key: true, equals: x}]}}}`, false},
		{"each_key in a branch without each", `{branches: [{name: one, subject: {kind: step, each: [/env/*]}, where: {each_key: true, equals: x}}, {name: two, subject: {kind: step}, where: {each_key: true, equals: x}}]}`, false},
		{"each_key in a join with each", `{subject: {kind: step}, where: {unit_has: {subject: {kind: step, each: [/env/*]}, where: {each_key: true, equals: x}}}}`, true},
		{"each_key in a join without each", `{subject: {kind: step, each: [/env/*]}, where: {unit_lacks: {subject: {kind: step}, where: {each_key: true, equals: x}}}}`, false},
		{"scan fact", `{subject: {kind: step}, where: {scan: /os, equals: linux}}`, true},
		{"scan pointer that is not a fact", `{subject: {kind: step}, where: {scan: /home, exists: false}}`, false},
	} {
		_, err := Compile(ruleFile("match: " + tc.match))
		if tc.ok && err != nil || !tc.ok && err == nil {
			t.Errorf("%s: Compile error = %v, accepted = %t", tc.name, err, tc.ok)
		}
	}
	// A severity case of a hit without each has no key: not assessed, never
	// an absent value that not_equals would accept.
	p := plan(t, `match: {subject: {kind: mcp_server}, where: {path: /x, equals: 1}}`)
	u := unitOf(node("mcp_server", "id", "n", "x", 1))
	res := p.Evaluate(u, Env{})
	if len(res.Hits) != 1 {
		t.Fatalf("%d hits, want 1", len(res.Hits))
	}
	if got := res.Hits[0].When(condition(t, `{"each_key":true,"not_equals":"x"}`), u, Env{}); got != Unknown {
		t.Errorf("each_key without each: %v, want U", got)
	}
	if got := res.Hits[0].When(condition(t, `{"scan":"/home","exists":false}`), u, Env{Scan: val(fields("os", "linux"))}); got != Unknown {
		t.Errorf("scan pointer that is not a fact: %v, want U", got)
	}
}

// TestBranches: branches run independently in file order, a hit records its
// branch and its own lets, and an Unknown in one branch does not hide the
// hit of another.
func TestBranches(t *testing.T) {
	t.Parallel()
	p := plan(t, `match:
  branches:
    - {name: zeta, subject: {kind: mcp_server}, where: {path: /x, equals: 1}}
    - {name: alpha, subject: {kind: mcp_server}, let: {l: {path: /y, equals: 2}}, where: {let: l, equals: true}}`)
	res := p.Evaluate(unitOf(
		node("mcp_server", "id", "a", "x", 1, "y", 2), node("mcp_server", "id", "b", "x", unknown("tree_truncated"), "y", 2),
		node("mcp_server", "id", "c", "x", 1, "y", 3),
	), Env{})
	checkPlan(t, "branches", res, OutcomeMatch, []string{"zeta:a", "zeta:c", "alpha:a", "alpha:b"},
		[]NotAssessed{{Path: "settings.json", Reason: "tree_truncated"}})
	if len(res.Hits) == 4 && (len(res.Hits[0].Lets) != 0 || !maps.Equal(res.Hits[2].Lets, map[string]Tri{"l": True})) {
		t.Errorf("lets of the hits: %v and %v", res.Hits[0].Lets, res.Hits[2].Lets)
	}
}

func TestSources(t *testing.T) {
	t.Parallel()
	u := unitOf(node("mcp_server", "id", "n", "s", "hello", "m", fields("a", 1, "b", 2)))
	config := Env{Config: val(fields("gha", fields("repository_visibility", "public")))}
	facts := Env{Scan: val(fields("os", "linux", "mode", unknown("unsupported_in_mode")))}
	skipped := []NotAssessed{{Path: "settings.json", Reason: "rule_skipped"}}
	for _, tc := range []struct {
		cond    string
		env     Env
		outcome Outcome
		hits    []string
		records []NotAssessed
	}{
		{`{path: /s, equals: hello}`, Env{}, OutcomeMatch, []string{":n /m/a", ":n /m/b"}, nil},
		{`{value: "", equals: 1}`, Env{}, OutcomeMatch, []string{":n /m/a"}, nil},
		{`{each_key: true, equals: b}`, Env{}, OutcomeMatch, []string{":n /m/b"}, nil},
		{`{config: gha.repository_visibility, equals: public}`, config, OutcomeMatch, nil, nil},
		{`{config: gha.repository_visibility, equals: private}`, config, OutcomeNoMatch, nil, nil},
		{`{config: gha.other, equals: public}`, config, OutcomeNoMatch, nil, nil},
		{`{config: gha.other, exists: false}`, config, OutcomeMatch, nil, nil},
		// A configuration or fact that was not provided is not assessed.
		{`{config: gha.repository_visibility, equals: public}`, Env{}, OutcomeNotAssessed, nil, skipped},
		{`{config: gha.other, exists: false}`, Env{}, OutcomeNotAssessed, nil, skipped},
		{`{scan: /os, equals: linux}`, facts, OutcomeMatch, nil, nil},
		{`{scan: /os, equals: windows}`, facts, OutcomeNoMatch, nil, nil},
		{`{scan: /mode, equals: local}`, facts, OutcomeNotAssessed, nil, []NotAssessed{{Path: "settings.json", Reason: "unsupported_in_mode"}}},
		{`{scan: /os, equals: linux}`, Env{}, OutcomeNotAssessed, nil, skipped},
		// No evidence is computed while a selector is matched.
		{`{evidence: /count, equals: 2}`, Env{}, OutcomeNotAssessed, nil, skipped},
	} {
		p := plan(t, "match: {subject: {kind: mcp_server, each: [/m/*]}, where: "+tc.cond+"}")
		checkPlan(t, tc.cond, p.Evaluate(u, tc.env), tc.outcome, tc.hits, tc.records)
	}
}

// TestSeverityCaseConditions: a condition of a severity case is evaluated in
// the context of a hit, with its lets and the computed evidence.
func TestSeverityCaseConditions(t *testing.T) {
	t.Parallel()
	p := plan(t, `match: {subject: {kind: mcp_server, each: [/m/*]}, let: {one: {value: "", equals: 1}}, where: {path: /s, equals: hello}}`)
	u := unitOf(node("mcp_server", "id", "n", "s", "hello", "m", fields("a", 1, "b", 2)))
	res := p.Evaluate(u, Env{})
	if len(res.Hits) != 2 {
		t.Fatalf("%d hits, want 2", len(res.Hits))
	}
	evidence := Env{Evidence: val(fields("count", 2))}
	for _, tc := range []struct {
		cond string
		env  Env
		want [2]Tri
	}{
		{`{"let":"one","equals":true}`, Env{}, [2]Tri{True, False}},
		{`{"value":"","equals":2}`, Env{}, [2]Tri{False, True}},
		{`{"each_key":true,"equals":"a"}`, Env{}, [2]Tri{True, False}},
		{`{"path":"/s","equals":"hello"}`, Env{}, [2]Tri{True, True}},
		{`{"evidence":"/count","equals":2}`, evidence, [2]Tri{True, True}},
		{`{"evidence":"/count","equals":2}`, Env{}, [2]Tri{Unknown, Unknown}},
		{`{"let":"nope","equals":true}`, Env{}, [2]Tri{Unknown, Unknown}},
		{`{"unit_has":{"subject":{"kind":"mcp_server"},"where":{"path":"/s","equals":"hello"},"same":["file"]}}`, Env{}, [2]Tri{True, True}},
	} {
		if got := [2]Tri{res.Hits[0].When(condition(t, tc.cond), u, tc.env), res.Hits[1].When(condition(t, tc.cond), u, tc.env)}; got != tc.want {
			t.Errorf("%s: %v, want %v", tc.cond, got, tc.want)
		}
	}
	if got := res.Hits[0].When(nil, u, Env{}); got != Unknown {
		t.Errorf("no condition: %v, want U", got)
	}
}

func TestTransforms(t *testing.T) {
	t.Parallel()
	u := unitOf(node("mcp_server", "id", "n",
		"url", "https://API.Example.com:8443/mcp/readonly?x=1", "script", "/opt/tools/Run.SH", "upper", "ÀBC Def",
		"cmd", "  npx -y server", "list", []any{1, 2, 3}, "word", "héllo", "num", 7, "tok", token(),
		"hostless", "evil.com:443/mcp",
	))
	for _, tc := range []struct {
		cond    string
		outcome Outcome
	}{
		{`{path: /url, transform: host, equals: api.example.com}`, OutcomeMatch},
		{`{path: /url, transform: url_path, equals: /mcp/readonly}`, OutcomeMatch},
		// Not /file: the node's own file field wins over a field of that name.
		{`{path: /script, transform: basename, equals: Run.SH}`, OutcomeMatch},
		{`{path: /upper, transform: lower, equals: "Àbc def"}`, OutcomeMatch}, // ASCII only
		{`{path: /cmd, transform: first_token, equals: npx}`, OutcomeMatch},
		{`{path: /list, transform: length, equals: 3}`, OutcomeMatch},
		{`{path: /word, transform: length, equals: 5}`, OutcomeMatch}, // code points
		{`{path: /upper, transform: lower, equals: "ÀBC Def"}`, OutcomeNoMatch},
		// A value the transform does not apply to satisfies no operator that
		// needs a value...
		{`{path: /num, transform: host, exists: true}`, OutcomeNoMatch},
		{`{path: /word, transform: host, exists: true}`, OutcomeNoMatch},
		{`{path: /num, transform: length, exists: true}`, OutcomeNoMatch},
		{`{path: /zz, transform: lower, equals: x}`, OutcomeNoMatch},
		// ...and cannot be judged by one that holds without a value, so that
		// an allow-list never passes a value it could not read.
		{`{path: /num, transform: lower, not_equals: x}`, OutcomeNotAssessed},
		{`{path: /hostless, transform: host, not_in: [trusted.example]}`, OutcomeNotAssessed},
		{`{path: /word, transform: url_path, exists: false}`, OutcomeNotAssessed},
		{`{path: /zz, transform: host, not_in: [trusted.example]}`, OutcomeMatch},
		{`{path: /url, transform: host, not_in: [trusted.example]}`, OutcomeMatch},
		// The text of a secret probe is not available to a transform.
		{`{path: /tok, transform: lower, equals: x}`, OutcomeNotAssessed},
		{`{path: /tok, transform: length, equals: 3}`, OutcomeNotAssessed},
	} {
		checkPlan(t, tc.cond, wherePlan(t, tc.cond).Evaluate(u, Env{}), tc.outcome, nil, nil)
	}
}

// TestEvery: acceptance criterion 3. With every, all resolved values must
// satisfy the operator, and no resolved value is no match.
func TestEvery(t *testing.T) {
	t.Parallel()
	u := unitOf(node("mcp_server", "id", "n", "all", []any{1, 1}, "mixed", []any{1, 2}, "empty", []any{},
		"part", []any{1, unknown("tree_truncated")}, "bad", []any{2, unknown("tree_truncated")}))
	for _, tc := range []struct {
		cond    string
		outcome Outcome
	}{
		{`{path: /all/*, equals: 1, every: true}`, OutcomeMatch},
		{`{path: /mixed/*, equals: 1, every: true}`, OutcomeNoMatch},
		{`{path: /mixed/*, equals: 2, every: false}`, OutcomeMatch},
		{`{path: /empty/*, equals: 1, every: true}`, OutcomeNoMatch},
		{`{path: /zz, equals: 1, every: true}`, OutcomeNoMatch},
		{`{path: /zz, not_equals: 1, every: true}`, OutcomeNoMatch},
		{`{path: /zz, exists: false, every: true}`, OutcomeNoMatch},
		{`{path: /zz, not_equals: 1}`, OutcomeMatch},
		// One failing value decides; otherwise an Unknown value could still fail.
		{`{path: /bad/*, equals: 1, every: true}`, OutcomeNoMatch},
		{`{path: /part/*, equals: 1, every: true}`, OutcomeNotAssessed},
	} {
		checkPlan(t, tc.cond, wherePlan(t, tc.cond).Evaluate(u, Env{}), tc.outcome, nil, nil)
	}
}

// TestCapture: the first satisfying value in document order is kept, also
// from a let and with every.
func TestCapture(t *testing.T) {
	t.Parallel()
	u := unitOf(node("mcp_server", "id", "n", "xs", []any{"a", "b", "c"}, "ys", []any{"c", "b"}))
	p := plan(t, `match:
  subject: {kind: mcp_server}
  let: {l: {path: /ys/*, in: [b, c], every: true, capture: from_let}}
  where:
    all_of:
      - {path: /xs/*, in: [b, c], capture: first}
      - {path: /xs/*, equals: zzz, capture: never}
      - {let: l, equals: true}`)
	if res := p.Evaluate(u, Env{}); res.Outcome != OutcomeNoMatch {
		t.Fatalf("outcome %d, want no match", res.Outcome)
	}
	p = plan(t, `match:
  subject: {kind: mcp_server}
  let: {l: {path: /ys/*, in: [b, c], every: true, capture: from_let}}
  where:
    all_of:
      - {path: /xs/*, in: [b, c], capture: first}
      - {none_of: [{path: /xs/*, equals: zzz, capture: never}]}
      - {let: l, equals: true}`)
	res := p.Evaluate(u, Env{})
	if len(res.Hits) != 1 {
		t.Fatalf("%d hits, want 1", len(res.Hits))
	}
	got := map[string]string{}
	for name, v := range res.Hits[0].Captures {
		got[name] = v.String()
	}
	if want := map[string]string{"first": `"b"`, "from_let": `"c"`}; !maps.Equal(got, want) {
		t.Errorf("captures = %v, want %v", got, want)
	}
}

// TestUnknownFilterFieldLeavesTheNodeUnselected: scan-engine §4.3 step 1.
func TestUnknownFilterFieldLeavesTheNodeUnselected(t *testing.T) {
	t.Parallel()
	hidden := node("mcp_server", "id", "hidden", "server", unknown("requires_permission"))
	hidden.File = "other.json"
	p := plan(t, `match: {subject: {kind: mcp_server, filter: {server: github}}}`)
	res := p.Evaluate(unitOf(node("mcp_server", "id", "seen", "server", "github"), hidden, node("mcp_server", "id", "else", "server", "x")), Env{})
	checkPlan(t, "filter", res, OutcomeMatch, []string{":seen"}, []NotAssessed{{Path: "other.json", Reason: "requires_permission"}})
	res = p.Evaluate(unitOf(hidden), Env{})
	checkPlan(t, "filter, only the hidden node", res, OutcomeNotAssessed, []string{}, []NotAssessed{{Path: "other.json", Reason: "requires_permission"}})
}

// TestPlanFailsClosed: a detector rule over a step without its workflow's
// triggers is not assessed, never "no finding" (SCN-602), a file
// that failed to parse is a record in every branch, and the context limit
// holds over all branches.
func TestPlanFailsClosed(t *testing.T) {
	t.Parallel()
	detector := example(t, "SCN-602")
	checkPlan(t, "detector", detector.Evaluate(unitOf(node("step", "id", "s")), Env{}), OutcomeNotAssessed, []string{}, []NotAssessed{{Path: "settings.json", Reason: reasonUnsupported}})
	p := plan(t, `match:
  branches:
    - {name: one, subject: {kind: mcp_server, each: [/m/*]}}
    - {name: two, subject: {kind: step}}`)
	u := Unit{Unparsed: []UnparsedFile{{Path: "ci.yml", Kinds: []string{"workflow", "step"}}}}
	checkPlan(t, "unparsed", p.Evaluate(u, Env{}), OutcomeNotAssessed, []string{}, []NotAssessed{{Path: "ci.yml", Reason: "input_unparsed"}})
	items := make([]any, MaxContexts)
	for i := range items {
		items[i] = i
	}
	u = unitOf(node("mcp_server", "id", "big", "m", items), node("step", "id", "s"))
	res := p.Evaluate(u, Env{})
	if len(res.Hits) != MaxContexts || !slices.Equal(res.NotAssessed, []NotAssessed{{Path: "settings.json", Reason: "rule_limit_exceeded"}}) {
		t.Errorf("limit: %d hits, records %v", len(res.Hits), res.NotAssessed)
	}
}

func example(t *testing.T, id string) *Plan {
	t.Helper()
	data, err := os.ReadFile("testdata/examples/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compile(data)
	if err != nil {
		t.Fatalf("Compile %s: %v", id, err)
	}
	return p
}

// scoped returns a node of the given client, as the model builder will make
// it for the example inputs of scan-engine §4.2.
func scoped(kind, client string, kv ...any) model.Node {
	n := node(kind, kv...)
	n.Client = client
	return n
}

// TestWorkedExampleSCN506: acceptance criterion 1 for the rule with three
// branches. Each input is the model of the case description in the rule
// file; the severity cases with unit_has are evaluated on the hit.
func TestWorkedExampleSCN506(t *testing.T) {
	t.Parallel()
	p := example(t, "SCN-506")
	allow := func(client, tool, server string, mcpTool any, raw string) model.Node {
		return scoped("permission_rule", client, "id", raw, "list", "allow", "tool", tool, "server", server, "mcp_tool", mcpTool, "raw", raw)
	}
	deny := allow("claude-code", "mcp", "github", nil, "mcp__github")
	deny.Fields[1].Value = val("deny")
	codex := func(mode string) model.Node {
		return scoped("mcp_server", "codex", "id", "codex github", "server", "github", "approval", fields("mode", mode), "raw", "default_tools_approval_mode")
	}
	server := func(pinned bool, transport string) model.Node {
		return scoped("mcp_server", "claude-code", "id", "github", "server", "github", "pinned", pinned, "transport", transport)
	}
	readonly := func(servers ...any) Env {
		return Env{Config: val(fields("readonly_servers", servers))}
	}
	for _, tc := range []struct {
		name     string
		unit     Unit
		hits     []string
		unpinned Tri // the severity case "unpinned" on the first hit
		remote   Tri
		listed   Tri // the severity case "declared-readonly" with github in readonly_servers
	}{
		{"tp-1-claude-server-wildcard", unitOf(allow("claude-code", "mcp", "github", nil, "mcp__github")), []string{"claude-allow:mcp__github"}, False, False, True},
		{"tp-2-cursor-all", unitOf(allow("cursor", "Mcp", "*", "*", "Mcp(*:*)")), []string{"cursor-allow:Mcp(*:*)"}, False, False, False},
		{"tp-3-codex-auto", unitOf(codex("auto")), []string{"codex-mode:codex github"}, False, False, True},
		{"tp-4-unpinned-high", unitOf(allow("claude-code", "mcp", "github", nil, "mcp__github"), server(false, "stdio")), []string{"claude-allow:mcp__github"}, True, False, True},
		{"pinned remote server", unitOf(allow("claude-code", "mcp", "github", nil, "mcp__github"), server(true, "http")), []string{"claude-allow:mcp__github"}, False, True, True},
		{"tn-1-single-tool", unitOf(allow("claude-code", "mcp", "github", "get_issue", "mcp__github__get_issue")), []string{}, 0, 0, 0},
		{"tn-2-codex-writes", unitOf(codex("writes")), []string{}, 0, 0, 0},
		{"tn-3-deny-list", unitOf(deny), []string{}, 0, 0, 0},
	} {
		res := p.Evaluate(tc.unit, Env{})
		outcome := OutcomeNoMatch
		if len(tc.hits) > 0 {
			outcome = OutcomeMatch
		}
		checkPlan(t, tc.name, res, outcome, tc.hits, []NotAssessed{})
		if len(res.Hits) == 0 {
			continue
		}
		cases := p.Rule.Severity.Cases
		if got := res.Hits[0].When(&cases[1].When, tc.unit, Env{}); cases[1].ID != "unpinned" || got != tc.unpinned {
			t.Errorf("%s: case %s = %v, want %v", tc.name, cases[1].ID, got, tc.unpinned)
		}
		if got := res.Hits[0].When(&cases[2].When, tc.unit, Env{}); cases[2].ID != "remote" || got != tc.remote {
			t.Errorf("%s: case %s = %v, want %v", tc.name, cases[2].ID, got, tc.remote)
		}
		// tn-4-readonly-configured is a hit whose severity case
		// declared-readonly asks for the server in readonly_servers. A
		// configuration that was not provided is not assessed, never "does
		// not hold".
		for _, c := range []struct {
			name string
			env  Env
			want Tri
		}{
			{"no configuration", Env{}, Unknown},
			{"github is listed", readonly("github"), tc.listed},
			{"another server is listed", readonly("docs"), False},
			{"no list in the configuration", Env{Config: val(fields())}, False},
		} {
			if got := res.Hits[0].When(&cases[0].When, tc.unit, c.env); cases[0].ID != "declared-readonly" || got != c.want {
				t.Errorf("%s, %s: case %s = %s, want %s", tc.name, c.name, cases[0].ID, got, c.want)
			}
		}
	}
}

// scn509 are the example inputs of SCN-509, one mcp_server node per case.
func scn509() (positives, negatives map[string]model.Node) {
	server := func(kv ...any) model.Node {
		return node("mcp_server", append([]any{"id", "github", "name", "github", "header_keys", []any{}}, kv...)...)
	}
	image := "ghcr.io/github/github-mcp-server"
	positives = map[string]model.Node{
		"tp-1-docker-image":   server("command_base", "docker", "package", fields("name", image), "args", []any{"run", "-i", "--rm", image}),
		"tp-2-remote-default": server("url_parts", fields("host", "api.githubcopilot.com", "path", "/mcp/"), "args", []any{}),
		"tp-3-binary-in-path": server("command_base", "github-mcp-server", "args", []any{"stdio"}),
	}
	negatives = map[string]model.Node{
		"tn-1-read-only-flag": server("command_base", "github-mcp-server", "args", []any{"stdio", "--read-only"}),
		"tn-2-readonly-url":   server("url_parts", fields("host", "api.githubcopilot.com", "path", "/mcp/readonly"), "args", []any{}),
		"tn-3-other-server":   server("command_base", "node", "package", fields("name", "other-server"), "args", []any{"server.js"}),
	}
	return positives, negatives
}

// TestWorkedExampleSCN509Lets: acceptance criterion 1 for the lets of
// SCN-509. The rule file itself uses the operators in_list, contains, prefix
// and suffix and a data list; this is its match with in_list, contains and
// suffix replaced by in or equals over the same field, prefix kept as it is
// (the docker -e form), and the same three lets and where. Project decision: the stand-in
// is dropped once the operators prefix, suffix, contains and in_config and
// in_list with the data lists are in place; the rule file is checked separately.
func TestWorkedExampleSCN509Lets(t *testing.T) {
	t.Parallel()
	p := plan(t, `match:
  subject: {kind: mcp_server}
  let:
    by_package:
      any_of:
        - {path: /package/name, in: [github-mcp-server, ghcr.io/github/github-mcp-server]}
        - {path: /command_base, equals: github-mcp-server}
    by_url:
      all_of:
        - {path: /url_parts/host, equals: api.githubcopilot.com}
        - {path: /url_parts/path, in: [/mcp, /mcp/, /mcp/readonly]}
    read_only:
      any_of:
        - {path: /args/*, in: ["--read-only", "--lockdown-mode"]}
        - {path: /args/*, prefix: ["GITHUB_READ_ONLY=", "GITHUB_LOCKDOWN_MODE="]}
        - {path: /env/GITHUB_READ_ONLY, exists: true}
        - {path: /env/GITHUB_LOCKDOWN_MODE, exists: true}
        - {path: /url_parts/path, equals: /mcp/readonly}
        - {path: /header_keys/*, in: [x-mcp-readonly, x-mcp-lockdown]}
  where:
    all_of:
      - any_of:
          - {let: by_package, equals: true}
          - {let: by_url, equals: true}
      - {let: read_only, equals: false}`)
	if want := example(t, "SCN-509").Rule.Match.Where; !slices.EqualFunc(p.Rule.Match.Where.AllOf, want.AllOf, func(a, b Condition) bool {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) == string(y)
	}) {
		t.Error("the where of this test is not the where of SCN-509")
	}
	positives, negatives := scn509()
	lets := map[string]map[string]Tri{
		"tp-1-docker-image":   {"by_package": True, "by_url": False, "read_only": False},
		"tp-2-remote-default": {"by_package": False, "by_url": True, "read_only": False},
		"tp-3-binary-in-path": {"by_package": True, "by_url": False, "read_only": False},
	}
	for name, n := range positives {
		res := p.Evaluate(unitOf(n), Env{})
		checkPlan(t, name, res, OutcomeMatch, []string{":github"}, []NotAssessed{})
		if len(res.Hits) == 1 && !maps.Equal(res.Hits[0].Lets, lets[name]) {
			t.Errorf("%s: lets = %v, want %v", name, res.Hits[0].Lets, lets[name])
		}
	}
	for name, n := range negatives {
		checkPlan(t, name, p.Evaluate(unitOf(n), Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
	}
	// Not an example input of the section: the read-only switch passed as a
	// docker -e environment entry.
	docker := node("mcp_server", "id", "github", "name", "github", "header_keys", []any{}, "command_base", "docker",
		"package", fields("name", "ghcr.io/github/github-mcp-server"),
		"args", []any{"run", "-i", "--rm", "-e", "GITHUB_READ_ONLY=1", "ghcr.io/github/github-mcp-server"})
	checkPlan(t, "docker -e read-only", p.Evaluate(unitOf(docker), Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
}

// TestWorkedExampleSCN509FailsClosed evaluates the rule file itself. While
// its operators are missing, a true positive is never "no match" and a true
// negative is never a hit. Once the missing operators are in place,
// this test is tightened to the hits of TestWorkedExampleSCN509Lets.
func TestWorkedExampleSCN509FailsClosed(t *testing.T) {
	t.Parallel()
	p := example(t, "SCN-509")
	positives, negatives := scn509()
	for name, n := range positives {
		if res := p.Evaluate(unitOf(n), Env{}); res.Outcome == OutcomeNoMatch {
			t.Errorf("%s: no match", name)
		}
	}
	for name, n := range negatives {
		if res := p.Evaluate(unitOf(n), Env{}); res.Outcome == OutcomeMatch {
			t.Errorf("%s: match", name)
		}
	}
}

// planMatch returns a random match with two lets (b refers to a), joins,
// every, a transform and, now and then, two branches.
func (g gen) planMatch() string {
	leaf := func() string {
		switch c := g.cond(2); g.r.IntN(6) {
		case 0:
			return `{"unit_has":{"subject":{"kind":"k"},"where":` + c + `,"same":["file"]}}`
		case 1:
			return `{"unit_lacks":{"subject":{"kind":["k","other"],"each":["/b/*"]},"where":` + c + `}}`
		case 2:
			return `{"let":"a","equals":` + g.pick("true", "false") + `}`
		case 3:
			return `{"let":"b","equals":true}`
		default:
			return c
		}
	}
	subject := `"kind":"k"`
	if g.r.IntN(2) == 0 {
		subject += `,"each":[` + strconv.Quote(g.pointer()) + `]`
	}
	sel := `"subject":{` + subject + `},"let":{"a":` + g.cond(2) + `,"b":{"any_of":[{"let":"a","equals":false},` + g.cond(1) + `]}},` +
		fmt.Sprintf(`"where":{%q:[%s,%s]}`, g.pick("all_of", "any_of", "none_of"), leaf(), leaf())
	if g.r.IntN(4) == 0 {
		return `{"branches":[{"name":"one",` + sel + `},{"name":"two","subject":{"kind":"other"},"where":` + g.cond(2) + `}]}`
	}
	return `{` + sel + `}`
}

// planOf builds the plan of a rule made in a test; its lets are in name
// order, which is the file order of the generated matches.
func planOf(r *Rule) *Plan {
	p := &Plan{Rule: r}
	if r.Match.Selector != nil {
		p.selectors = []planSelector{{sel: r.Match.Selector}}
	}
	for i := range r.Match.Branches {
		p.selectors = append(p.selectors, planSelector{branch: r.Match.Branches[i].Name, sel: &r.Match.Branches[i].Selector})
	}
	for i := range p.selectors {
		p.selectors[i].lets = slices.Sorted(maps.Keys(p.selectors[i].sel.Let))
	}
	return p
}

// TestPlanProperty: as TestEvalProperty, for plans with lets, branches,
// joins, every and transforms. A match or a no match never depends on an
// Unknown input: it stays whatever the Unknown values turn out to be.
func TestPlanProperty(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(51, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	const rounds, refinements = 1500, 6
	var outcomes [3]int
	for round := range rounds {
		match := g.planMatch()
		p, u := planOf(rule(t, match)), g.unit(15)
		res := p.Evaluate(u, Env{})
		outcomes[res.Outcome]++
		want := OutcomeNoMatch
		switch {
		case len(res.Hits) > 0:
			want = OutcomeMatch
		case len(res.NotAssessed) > 0:
			want = OutcomeNotAssessed
		}
		if res.Outcome != want {
			t.Fatalf("round %d: outcome %d with %d hits and %d records", round, res.Outcome, len(res.Hits), len(res.NotAssessed))
		}
		if res.Outcome == OutcomeNotAssessed {
			continue
		}
		for range refinements {
			concrete, _ := g.refineUnit(u)
			if got := p.Evaluate(concrete, Env{}).Outcome; got != res.Outcome {
				t.Fatalf("round %d: %s\nunit %v\noutcome %d became %d on %v: it depended on an Unknown input", round, match, u.Nodes, res.Outcome, got, concrete.Nodes)
			}
		}
	}
	t.Logf("outcomes: %d not assessed, %d no match, %d match", outcomes[0], outcomes[1], outcomes[2])
	if min(outcomes[0], outcomes[1], outcomes[2]) < rounds/20 {
		t.Errorf("the generator is degenerate: outcomes %v", outcomes)
	}
}
