// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestIndexOverlongValues: a value over the cap of SEC-5 is unknown to every rule that reads
// it, and a rule with an argument matcher that asks or blocks then holds (SEC-3), whatever its
// kind and program. The index does not leave such a rule out: the record is that of the
// evaluation over every rule.
func TestIndexOverlongValues(t *testing.T) {
	t.Parallel()

	e := merged(t, org(rules(
		rule("npm-command", `{kind: shell, program: npm, args_match: ["--force"], command_regex: "x"}`, "blocked"),
		rule("npm-branch", `{kind: shell, program: npm, args_match: ["--force"], branch: [main]}`, "blocked"),
		rule("npm-repo", `{kind: shell, program: npm, args_match: ["--force"], repo: ["github.com/example/*"]}`, "blocked"),
		rule("npm-tool", `{kind: shell, program: npm, args_match: ["--force"], native_tool: "B*"}`, "blocked"),
		rule("npm-server", `{kind: shell, program: npm, args_match: ["--force"], mcp: {server: "s*", tool: "t*", arg_matches: {sql: "x"}}}`, "blocked"),
		rule("rest", "{kind: [shell, file_read, mcp_call]}", "auto"))))
	c := decoded(t, e)

	// A verified load keeps the when blocks as text until a rule is a candidate: an action the index cannot
	// narrow must still be evaluated with every block read.
	verified, err := DecodeVerified(encoded(t, compileOf(t, e)))
	if err != nil || verified.Bind(testDevice(t)) != nil {
		t.Fatalf("verified load: %v", err)
	}

	long := strings.Repeat("a", maxSubjectBytes+1)

	for name, tc := range map[string]struct {
		s      Subject
		change func(s *Subject)
		want   string
	}{
		"nothing": {pushMain(), func(*Subject) {}, "auto by org/rest"},
		"value at the cap": {
			pushMain(), func(s *Subject) { s.Action.Shell.Command = long[1:] }, "auto by org/rest",
		},
		"command":         {pushMain(), func(s *Subject) { s.Action.Shell.Command = long }, "blocked by org/npm-command"},
		"argument":        {pushMain(), func(s *Subject) { s.Args[0][0] = long }, "auto by org/rest"},
		"program":         {pushMain(), func(s *Subject) { s.Action.Shell.Segments[0].Program = long }, "blocked by org/npm-server"},
		"sub-command":     {pushMain(), func(s *Subject) { s.Action.Shell.Segments[0].Subcommand = long }, "blocked by org/npm-server"},
		"written program": {pushMain(), func(s *Subject) { s.Written[0] = long }, "blocked by org/npm-server"},
		"branch":          {readKey(), func(s *Subject) { s.Action.Repo.Branch = long }, "blocked by org/npm-branch"},
		"remote":          {readKey(), func(s *Subject) { s.Action.Repo.Remote = long }, "blocked by org/npm-repo"},
		"native tool":     {readKey(), func(s *Subject) { s.Action.NativeTool = long }, "blocked by org/npm-tool"},
		"server":          {subject(call("srv", "query", "")), func(s *Subject) { s.Action.MCP.Server = long }, "blocked by org/npm-server"},
		"tool":            {subject(call("srv", "query", "")), func(s *Subject) { s.Action.MCP.Tool = long }, "blocked by org/npm-server"},
		"call argument": {
			subject(call("srv", "query", "")), func(s *Subject) { s.Action.MCP.Args = json.RawMessage(`{"sql":"` + long + `"}`) },
			"blocked by org/npm-server",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tc.change(&tc.s)

			for _, s := range []Subject{tc.s, in("unattended", tc.s)} {
				equal(t, "indexed record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, c.policy))))
				equal(t, "verified record", string(record(t, verified.Evaluate(s))), string(record(t, Evaluate(s, c.policy))))
			}

			equal(t, "record", brief(c.Evaluate(in("interactive", tc.s))), tc.want+", enforced true, mode enforce")
		})
	}
}

// TestIndexViewIsSmall: the view of an evaluation copies its candidates once, in lists of
// exactly their number, and appending to one of them does not reach another.
func TestIndexViewIsSmall(t *testing.T) {
	c := decoded(t, merged(t,
		team("payments", rules(rule("a", "{kind: shell}", "ask"), rule("b", "{kind: net_fetch}", "ask"))+
			"unattended:\n  rules:\n"+rule("c", "{kind: shell}", "blocked")),
		org(rules(rule("d", "{kind: shell, program: npm}", "ask"), rule("e", "{kind: shell, program: git}", "ask"), rule("f", "{class: publish}", "ask")))))

	var got [][]string

	for _, l := range c.index.view(c.policy, pushMain().Action).Effective.Layers {
		for _, list := range ruleLists(l.Doc) {
			ids := []string{}
			for _, r := range list {
				ids = append(ids, r.ID)
			}

			got = append(got, ids)

			if cap(list) != len(list) {
				t.Errorf("a list of %d candidates has room for %d", len(list), cap(list))
			}
		}
	}

	equal(t, "candidates by layer and list", got, [][]string{{"e", "f"}, {}, {"a"}, {"c"}})

	bench := decoded(t, benchPolicy(t))
	subjects := benchSubjects()

	perView := testing.AllocsPerRun(5, func() {
		for _, s := range subjects {
			bench.index.view(bench.policy, s.Action)
		}
	}) / float64(len(subjects))
	// It is 9, and 10 with the race detector; lists that grow by appending made it 12.8.
	if perView > 11 {
		t.Errorf("%.1f allocations per view of the 200-rule policy, want at most 11", perView)
	}
}

// TestDecodeAllocations: a hook decodes the policy file on every call. The allocations stand
// in for the time, as in TestEvaluate200Baseline; reading every when block back from its
// normal form a second time made 26,500 of them.
func TestDecodeAllocations(t *testing.T) {
	data := encoded(t, compileOf(t, benchPolicy(t)))

	if got := testing.AllocsPerRun(5, func() {
		if _, err := Decode(data); err != nil {
			t.Fatal(err)
		}
	}); got > 20000 {
		t.Errorf("%.0f allocations per Decode of the 200-rule policy, want at most 20000", got)
	}
}

// TestEncodeRefusesTooLarge: Encode returns nothing that Decode refuses for its size, so a
// policy over the limit fails when it is compiled and not when a hook reads it.
func TestEncodeRefusesTooLarge(t *testing.T) {
	c := compileOf(t, merged(t, org(rules(rule("r", "{kind: shell, program: git}", "auto")))))
	c.Notes = []CompileNote{{RuleID: "org/r", Note: ""}}
	frame := len(encoded(t, c))
	c.Notes[0].Note = strings.Repeat("n", maxCompiledBytes-frame)

	data := encoded(t, c)
	equal(t, "the largest file", len(data), maxCompiledBytes)

	if _, err := Decode(data); err != nil {
		t.Errorf("Decode of the largest file: %v", err)
	}

	c.Notes[0].Note += "n"
	if data, err := c.Encode(); data != nil || err == nil || !strings.Contains(err.Error(), "larger than Decode reads") {
		t.Errorf("one byte more: Encode = %d bytes, %v; want an error that names the size", len(data), err)
	}
}

// TestNormalWhen: the normal form holds the matchers that are set, scalars as lists, with the
// keys in order; an empty list or object that is set stays, and text is escaped once.
func TestNormalWhen(t *testing.T) {
	no := false

	for want, w := range map[string]When{
		`{}`: {},
		`{"file_exists":false,"kind":[],"port":[443],"secrets_in_args":[]}`: {
			Kind: OneOrMore{}, Port: Ports{443}, FileExists: &no, SecretsInArgs: &SecretsInArgs{},
		},
		`{"command_regex":"a\u003cb","path_op":"write","secrets_in_args":["aws"]}`: {
			CommandRegex: "a<b", PathOp: "write", SecretsInArgs: &SecretsInArgs{Patterns: []string{"aws"}},
		},
		`{"mcp":{"arg_equals":{"a":"","b":1.0,"c":true},"arg_matches":{},"server":["s"]},"secrets_in_args":"any","session":{},"time":{"outside":["w"]}}`: {
			SecretsInArgs: &SecretsInArgs{Any: true}, Session: &SessionMatcher{}, Time: &TimeMatcher{Outside: OneOrMore{"w"}},
			MCP: &MCPMatcher{Server: OneOrMore{"s"}, ArgEquals: map[string]any{"b": json.Number("1.0"), "a": "", "c": true}, ArgMatches: map[string]string{}},
		},
	} {
		got, err := normalWhen(w)
		if err != nil || string(got) != want {
			t.Errorf("normalWhen = %s, %v; want %s", got, err, want)
		}
	}

	for name, w := range map[string]When{
		"command_regex": {CommandRegex: "("},
		"arg_matches":   {MCP: &MCPMatcher{ArgMatches: map[string]string{"sql": "("}}},
		"arg_equals":    {MCP: &MCPMatcher{ArgEquals: map[string]any{"n": json.Number("x")}}},
	} {
		if got, err := normalWhen(w); got != nil || err == nil {
			t.Errorf("%s: normalWhen = %s, %v; want an error", name, got, err)
		}
	}
}
