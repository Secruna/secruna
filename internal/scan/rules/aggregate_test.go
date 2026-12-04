// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// rendered returns the evidence of every group as "name=value" pairs in
// name order.
func rendered(groups []Group) []string {
	out := []string{}
	for _, g := range groups {
		var fields []string
		for _, name := range slices.Sorted(maps.Keys(g.Evidence)) {
			fields = append(fields, name+"="+g.Evidence[name].String())
		}
		out = append(out, strings.Join(fields, " "))
	}
	return out
}

func checkGroups(t *testing.T, what string, groups []Group, want []string, sizes []int) {
	t.Helper()
	if got := rendered(groups); !slices.Equal(got, want) {
		t.Errorf("%s: evidence\n got %q\nwant %q", what, got, want)
	}
	got := []int{}
	for _, g := range groups {
		got = append(got, len(g.Hits))
	}
	if !slices.Equal(got, sizes) {
		t.Errorf("%s: hits per group = %v, want %v", what, got, sizes)
	}
}

// TestAggregateModes: acceptance criterion 4 and the three other modes.
func TestAggregateModes(t *testing.T) {
	t.Parallel()
	mk := func(id, file string, env ...any) model.Node {
		n := node("mcp_server", "id", id, "env", fields(env...))
		n.File = file
		return n
	}
	u := unitOf(mk("n1", "a.json", "A", "bad", "B", "ok", "C", "bad"), mk("n2", "a.json", "D", "bad"), mk("n3", "b.json", "E", "bad"))
	for _, tc := range []struct {
		mode  string
		want  []string
		sizes []int
	}{
		{"none", []string{`at="/env/A" id="n1" key="A"`, `at="/env/C" id="n1" key="C"`, `at="/env/D" id="n2" key="D"`, `at="/env/E" id="n3" key="E"`}, []int{1, 1, 1, 1}},
		{"", []string{`at="/env/A" id="n1" key="A"`, `at="/env/C" id="n1" key="C"`, `at="/env/D" id="n2" key="D"`, `at="/env/E" id="n3" key="E"`}, []int{1, 1, 1, 1}},
		{"subject", []string{`at=["/env/A","/env/C"] id=["n1","n1"] key=["A","C"]`, `at=["/env/D"] id=["n2"] key=["D"]`, `at=["/env/E"] id=["n3"] key=["E"]`}, []int{2, 1, 1}},
		{"file", []string{`at=["/env/A","/env/C","/env/D"] id=["n1","n1","n2"] key=["A","C","D"]`, `at=["/env/E"] id=["n3"] key=["E"]`}, []int{3, 1}},
		{"unit", []string{`at=["/env/A","/env/C","/env/D","/env/E"] id=["n1","n1","n2","n3"] key=["A","C","D","E"]`}, []int{4}},
	} {
		aggregate := ""
		if tc.mode != "" {
			aggregate = "\n  aggregate: " + tc.mode
		}
		p := plan(t, `match: {subject: {kind: mcp_server, each: [/env/*]}, where: {value: "", equals: bad}}
report:
  message: message`+aggregate+`
  evidence: {key: {from: each_key}, at: {from: value_pointer}, id: {from: "path:/id"}}`)
		res := p.Evaluate(u, Env{})
		checkGroups(t, "aggregate "+tc.mode, p.Aggregate(res.Hits, Env{}), tc.want, tc.sizes)
		if groups := p.Aggregate(nil, Env{}); len(groups) != 0 {
			t.Errorf("aggregate %s: %d groups without a hit", tc.mode, len(groups))
		}
	}
}

// TestBranchDuplicates: two branches that hit the same node with the same
// discriminator are one finding, of the first branch in file order.
func TestBranchDuplicates(t *testing.T) {
	t.Parallel()
	u := unitOf(node("mcp_server", "id", "a", "server", "s1", "x", 1, "y", 2), node("mcp_server", "id", "b", "server", "s2", "x", 0, "y", 2))
	body := `match:
  branches:
    - {name: zeta, subject: {kind: mcp_server}, where: {path: /x, equals: 1}}
    - {name: alpha, subject: {kind: mcp_server}, where: {path: /y, equals: 2}}
report:
  message: message
  location: subject
  evidence: {server: {from: "path:/server"}, branch: {from: branch}}`
	for _, tc := range []struct {
		name, fingerprint string
		want              []string
	}{
		{"same discriminator", `{discriminator: "{{server}}"}`, []string{`branch="zeta" server="s1"`, `branch="alpha" server="s2"`}},
		{"no discriminator", `{}`, []string{`branch="zeta" server="s1"`, `branch="alpha" server="s2"`}},
		{"discriminator with the branch", `{discriminator: "{{server}}|{{branch}}"}`, []string{`branch="zeta" server="s1"`, `branch="alpha" server="s1"`, `branch="alpha" server="s2"`}},
	} {
		p := plan(t, body+"\n  fingerprint: "+tc.fingerprint)
		res := p.Evaluate(u, Env{})
		if got := planHits(res); !slices.Equal(got, []string{"zeta:a", "alpha:a", "alpha:b"}) {
			t.Fatalf("%s: hits %q", tc.name, got)
		}
		if got := rendered(p.Aggregate(res.Hits, Env{})); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
	// Under the default location the anchor is the value: two branches that
	// hit the same value are one finding, two values are two.
	byValue := plan(t, `match:
  branches:
    - {name: zeta, subject: {kind: mcp_server, each: [/x, /y]}, where: {value: "", equals: 1}}
    - {name: alpha, subject: {kind: mcp_server, each: [/x, /y]}, where: {value: "", exists: true}}
report: {message: message, evidence: {at: {from: value_pointer}, branch: {from: branch}}}`)
	got := rendered(byValue.Aggregate(byValue.Evaluate(u, Env{}).Hits, Env{}))
	if want := []string{`at="/x" branch="zeta"`, `at="/y" branch="alpha"`, `at="/x" branch="alpha"`, `at="/y" branch="alpha"`}; !slices.Equal(got, want) {
		t.Errorf("default location:\n got %q\nwant %q", got, want)
	}
	// A discriminator field that cannot be compared (not an evidence field,
	// Unknown, a secret probe) never merges two findings: a dropped
	// finding is a lost finding. The template syntax is the one the loader
	// checks, spaces and members included.
	hidden := unitOf(node("mcp_server", "id", "a", "server", unknown("requires_permission"), "tok", token(), "x", 1, "y", 2))
	for _, tc := range []struct{ name, discriminator string }{
		{"not an evidence field", `{{nope}}`},
		{"Unknown", `{{server}}`},
		{"secret probe", `{{ tok }}`},
		{"member of an Unknown", `{{server.name}}`},
	} {
		p := plan(t, body+"\n  fingerprint: {discriminator: \""+tc.discriminator+"\"}")
		p.Rule.Report.Evidence["tok"] = Evidence{From: "path:/tok"}
		if got := p.Aggregate(p.Evaluate(hidden, Env{}).Hits, Env{}); len(got) != 2 {
			t.Errorf("%s: %d findings, want 2", tc.name, len(got))
		}
	}
	member := plan(t, body+"\n  fingerprint: {discriminator: \"{{ server.name }}\"}")
	if got := rendered(member.Aggregate(member.Evaluate(u, Env{}).Hits, Env{})); len(got) != 2 {
		t.Errorf("member of a known field: %q, want 2 findings", got)
	}

	// One branch that reaches the same value twice is not a duplicate of itself.
	p := plan(t, `match: {subject: {kind: mcp_server, each: [/x, /*]}, where: {value: "", equals: 1}}
report: {message: message, location: subject, evidence: {at: {from: value_pointer}}}`)
	if got := rendered(p.Aggregate(p.Evaluate(u, Env{}).Hits, Env{})); !slices.Equal(got, []string{`at="/x"`, `at="/x"`}) {
		t.Errorf("one branch: %q", got)
	}
}

// TestEvidenceSources: every from of scan-engine §4.4 that a declarative
// rule can compute. What is not available is null or Unknown, never invented.
func TestEvidenceSources(t *testing.T) {
	t.Parallel()
	p := plan(t, `match:
  branches:
    - name: only
      subject: {kind: mcp_server, each: [/env/*]}
      let:
        yes: {path: /id, equals: n}
        no: {path: /id, equals: other}
        unknown: {path: /hidden, equals: 1}
      where: {path: /args/*, in: [b, c], capture: arg}
report:
  message: message
  evidence:
    a_value: {from: value}
    b_pointer: {from: value_pointer}
    c_key: {from: each_key}
    d_branch: {from: branch}
    e_path: {from: "path:/id"}
    f_many: {from: "path:/args/*"}
    g_absent: {from: "path:/zz"}
    h_hidden: {from: "path:/hidden"}
    i_capture: {from: "capture:arg"}
    j_no_capture: {from: "capture:nope"}
    k_yes: {from: "let:yes"}
    l_no: {from: "let:no"}
    m_unknown: {from: "let:unknown"}
    n_scan: {from: "scan:/os"}
    o_literal: {from: "literal:some text"}
    p_detector: {from: detector}`)
	u := unitOf(node("mcp_server", "id", "n", "env", fields("KEY", "v"), "args", []any{"a", "b", "c"}, "hidden", unknown("requires_permission")))
	res := p.Evaluate(u, Env{})
	want := `a_value="v" b_pointer="/env/KEY" c_key="KEY" d_branch="only" e_path="n" f_many=["a","b","c"] g_absent=null ` +
		`h_hidden=<unknown:requires_permission> i_capture="b" j_no_capture=null k_yes=true l_no=false m_unknown=null ` +
		`n_scan="linux" o_literal="some text" p_detector=<unknown:rule_skipped>`
	if got := rendered(p.Aggregate(res.Hits, Env{Scan: val(fields("os", "linux"))})); !slices.Equal(got, []string{want}) {
		t.Errorf("evidence\n got %q\nwant %q", got, want)
	}
	// A run fact that was not provided is Unknown.
	if got := p.Aggregate(res.Hits, Env{}); len(got) != 1 || !got[0].Evidence["n_scan"].IsUnknown() {
		t.Errorf("scan fact without facts: %v", rendered(got))
	}
}
