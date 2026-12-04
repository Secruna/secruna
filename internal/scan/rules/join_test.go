// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// The group fields of scan-engine §4.3.
func groupFieldNames() []string {
	return []string{"file", "client", "scope", "server", "workflow", "job"}
}

// groupNode returns a node whose six group fields have the given values.
func groupNode(kind string, group map[string]string, kv ...any) model.Node {
	n := node(kind, append([]any{"server", group["server"], "workflow", group["workflow"], "job", group["job"]}, kv...)...)
	n.File, n.Client, n.Scope = group["file"], group["client"], model.Scope(group["scope"])
	return n
}

// groupOf returns the value other for every group field and the value own
// for the field named.
func groupOf(field, own, other string) map[string]string {
	out := map[string]string{}
	for _, f := range groupFieldNames() {
		out[f] = other
	}
	out[field] = own
	return out
}

func joinPlan(t *testing.T, join, query string) *Plan {
	t.Helper()
	return plan(t, "match: {subject: {kind: permission_rule}, where: {"+join+": "+query+"}}")
}

// TestJoinGroupFields: same compares exactly the listed group fields between
// the candidate and the current node.
func TestJoinGroupFields(t *testing.T) {
	t.Parallel()
	subject := groupNode("permission_rule", groupOf("file", "a", "a"), "id", "p")
	for _, f := range groupFieldNames() {
		query := `{subject: {kind: mcp_server}, where: {path: /ok, equals: true}, same: [` + f + `]}`
		has, lacks := joinPlan(t, "unit_has", query), joinPlan(t, "unit_lacks", query)
		// Equal on the field and different on the five others: the same group.
		u := unitOf(subject, groupNode("mcp_server", groupOf(f, "a", "b"), "ok", true))
		checkPlan(t, "unit_has, same "+f, has.Evaluate(u, Env{}), OutcomeMatch, []string{":p"}, []NotAssessed{})
		checkPlan(t, "unit_lacks, same "+f, lacks.Evaluate(u, Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
		// Different on the field only: another group.
		u = unitOf(subject, groupNode("mcp_server", groupOf(f, "b", "a"), "ok", true))
		checkPlan(t, "unit_has, other "+f, has.Evaluate(u, Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
		checkPlan(t, "unit_lacks, other "+f, lacks.Evaluate(u, Env{}), OutcomeMatch, []string{":p"}, []NotAssessed{})
	}
	all := `{subject: {kind: mcp_server}, where: {path: /ok, equals: true}, same: [` + strings.Join(groupFieldNames(), ", ") + `]}`
	u := unitOf(subject, groupNode("mcp_server", groupOf("job", "b", "a"), "ok", true))
	checkPlan(t, "every field, one differs", joinPlan(t, "unit_has", all).Evaluate(u, Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
	u = unitOf(subject, groupNode("mcp_server", groupOf("job", "a", "a"), "ok", true))
	checkPlan(t, "every field", joinPlan(t, "unit_has", all).Evaluate(u, Env{}), OutcomeMatch, []string{":p"}, []NotAssessed{})

	// A node without the field is in no group; without same every node is a candidate.
	bare := node("mcp_server", "ok", true)
	u = unitOf(node("permission_rule", "id", "p"), bare)
	checkPlan(t, "field absent", joinPlan(t, "unit_has", `{subject: {kind: mcp_server}, same: [workflow]}`).Evaluate(u, Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
	checkPlan(t, "no same", joinPlan(t, "unit_has", `{subject: {kind: mcp_server}}`).Evaluate(u, Env{}), OutcomeMatch, []string{":p"}, []NotAssessed{})

	// A field that is not a group field is not assessed. The schema rejects
	// it, so it is set on the compiled rule.
	p := joinPlan(t, "unit_has", `{subject: {kind: mcp_server}, same: [file]}`)
	p.Rule.Match.Where.UnitHas.Same = []string{"name"}
	checkPlan(t, "not a group field", p.Evaluate(u, Env{}), OutcomeNotAssessed, []string{}, []NotAssessed{{Path: "settings.json", Reason: "rule_skipped"}})
}

// TestJoinIncludesTheCurrentNodeAndItsContexts: the current node is a
// candidate, and a candidate matches when one of its each contexts does.
func TestJoinIncludesTheCurrentNodeAndItsContexts(t *testing.T) {
	t.Parallel()
	p := plan(t, `match:
  subject: {kind: mcp_server}
  where: {unit_has: {subject: {kind: mcp_server, each: [/tools/*]}, where: {value: "", equals: write}, same: [file]}}`)
	checkPlan(t, "itself", p.Evaluate(unitOf(node("mcp_server", "id", "n", "tools", []any{"read", "write"})), Env{}), OutcomeMatch, []string{":n"}, []NotAssessed{})
	checkPlan(t, "no context", p.Evaluate(unitOf(node("mcp_server", "id", "n", "tools", []any{"read"})), Env{}), OutcomeNoMatch, []string{}, []NotAssessed{})
}

// TestJoinTriState: acceptance criterion 2. A join over a selector with an
// Unknown input is not assessed under unit_has and stays not assessed under
// unit_lacks; only a candidate that matches decides it.
func TestJoinTriState(t *testing.T) {
	t.Parallel()
	query := `{subject: {kind: mcp_server, filter: {on: true}}, where: {path: /pinned, equals: true}, same: [server]}`
	has, lacks := joinPlan(t, "unit_has", query), joinPlan(t, "unit_lacks", query)
	subject := node("permission_rule", "id", "p", "server", "s")
	q := func(on, server, pinned any) model.Node {
		return node("mcp_server", "on", on, "server", server, "pinned", pinned)
	}
	u := unknown("requires_permission")
	denied := []NotAssessed{{Path: "settings.json", Reason: "requires_permission"}}
	for _, tc := range []struct {
		name       string
		candidates []model.Node
		unparsed   []UnparsedFile
		has        Outcome // unit_lacks is its negation; not assessed stays
		records    []NotAssessed
	}{
		{"no candidate", nil, nil, OutcomeNoMatch, []NotAssessed{}},
		{"a match", []model.Node{q(true, "s", true)}, nil, OutcomeMatch, []NotAssessed{}},
		{"no match", []model.Node{q(true, "s", false)}, nil, OutcomeNoMatch, []NotAssessed{}},
		{"filtered out", []model.Node{q(false, "s", true)}, nil, OutcomeNoMatch, []NotAssessed{}},
		{"Unknown input of where", []model.Node{q(true, "s", u)}, nil, OutcomeNotAssessed, denied},
		{"Unknown filter field", []model.Node{q(u, "s", true)}, nil, OutcomeNotAssessed, denied},
		{"Unknown group field", []model.Node{q(true, u, true)}, nil, OutcomeNotAssessed, denied},
		{"unparsed file of the kind", nil, []UnparsedFile{{Path: ".mcp.json", Kinds: []string{"mcp_server"}}}, OutcomeNotAssessed, []NotAssessed{{Path: "settings.json", Reason: "input_unparsed"}}},
		{"unparsed file of another kind", nil, []UnparsedFile{{Path: "ci.yml", Kinds: []string{"step"}}}, OutcomeNoMatch, []NotAssessed{}},
		{"Unknown beside a match", []model.Node{q(true, "s", u), q(true, "s", true)}, nil, OutcomeMatch, []NotAssessed{}},
		{"Unknown in another group", []model.Node{q(true, "other", u)}, nil, OutcomeNoMatch, []NotAssessed{}},
	} {
		unit := Unit{Nodes: append([]model.Node{subject}, tc.candidates...), Unparsed: tc.unparsed}
		checkPlan(t, "unit_has: "+tc.name, has.Evaluate(unit, Env{}), tc.has, nil, tc.records)
		negated := map[Outcome]Outcome{OutcomeMatch: OutcomeNoMatch, OutcomeNoMatch: OutcomeMatch, OutcomeNotAssessed: OutcomeNotAssessed}[tc.has]
		res := lacks.Evaluate(unit, Env{})
		checkPlan(t, "unit_lacks: "+tc.name, res, negated, nil, tc.records)
		if tc.has == OutcomeNotAssessed && len(res.Hits) != 0 {
			t.Errorf("unit_lacks: %s: a hit from an Unknown input", tc.name)
		}
	}
}

// tools returns n distinct tool names.
func tools(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = "t" + strconv.Itoa(i)
	}
	return out
}

// TestJoinContextsCountAgainstTheRuleLimit: the contexts a join evaluates
// count against the limit of 10,000 contexts per rule and unit
// (scan-engine §4.3 step 2), together with the selector's own contexts,
// those of every other join and those of severity cases.
func TestJoinContextsCountAgainstTheRuleLimit(t *testing.T) {
	t.Parallel()
	limit := []NotAssessed{{Path: "settings.json", Reason: "rule_limit_exceeded"}}
	big := node("mcp_server", "id", "big", "tools", tools(6000))
	u := unitOf(node("permission_rule", "id", "p1"), node("permission_rule", "id", "p2"), big)
	query := `{subject: {kind: mcp_server, each: [/tools/*]}, where: {value: "", equals: never}}`
	// Two outer contexts, each joining over 6,000 contexts: 12,002 in all.
	// The first is decided within the limit and its hit is kept, as for the
	// selector's own contexts; the second is not assessed.
	checkPlan(t, "unit_has", joinPlan(t, "unit_has", query).Evaluate(u, Env{}), OutcomeNotAssessed, []string{}, limit)
	checkPlan(t, "unit_lacks", joinPlan(t, "unit_lacks", query).Evaluate(u, Env{}), OutcomeMatch, []string{":p1"}, limit)
	// One outer context: 6,001 contexts are within the limit.
	one := unitOf(node("permission_rule", "id", "p1"), big)
	checkPlan(t, "one join", joinPlan(t, "unit_lacks", query).Evaluate(one, Env{}), OutcomeMatch, []string{":p1"}, []NotAssessed{})
	// A join nested in the where of a join counts too: 1 + 200 × (1 + 200).
	nested := plan(t, `match:
  subject: {kind: permission_rule}
  where: {unit_has: {subject: {kind: mcp_server, each: [/tools/*]}, where: {unit_has: {subject: {kind: mcp_server, each: [/tools/*]}, where: {value: "", equals: never}}}}}`)
	small := unitOf(node("permission_rule", "id", "p1"), node("mcp_server", "tools", tools(200)))
	checkPlan(t, "nested", nested.Evaluate(small, Env{}), OutcomeNotAssessed, []string{}, limit)

	// A severity case of a hit spends what is left of the rule's limit.
	p := plan(t, `match: {subject: {kind: mcp_server, each: [/tools/*]}, where: {value: "", equals: t0}}`)
	res := p.Evaluate(unitOf(big), Env{})
	if len(res.Hits) != 1 {
		t.Fatalf("%d hits, want 1", len(res.Hits))
	}
	join := condition(t, `{"unit_lacks":{"subject":{"kind":"mcp_server","each":["/tools/*"]},"where":{"value":"","equals":"never"}}}`)
	if got := res.Hits[0].When(join, unitOf(big), Env{}); got != Unknown {
		t.Errorf("severity case after 6,000 contexts: %v, want U", got)
	}
}
