// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy/gen"
	"github.com/secruna/secruna/pkg/schema"
)

// testDevice is the Linux device of compiled(): the home /home/alice, the workspace
// /home/alice/proj.
func testDevice(tb testing.TB) Sets {
	tb.Helper()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	roots := []string{"/home/alice/proj"}

	builtin, err := action.NewScopes(ctx, roots, nil)
	if err != nil {
		tb.Fatal(err)
	}

	return Sets{Builtin: builtin, Paths: ctx, WorkspaceRoots: roots}
}

// compileOf compiles an effective policy; the digest of a document is that of its file name.
func compileOf(tb testing.TB, e *Effective) *Compiled {
	tb.Helper()

	opt := CompileOptions{
		Downgrades: BuiltinDowngrades,
		Engine:     Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{},
		InputsDigest: Digest([]byte("inputs")), CompiledAt: "2026-11-23T10:00:00Z", SecrunaVersion: "0.1.0", BundleVersion: 12,
		Notes: []CompileNote{{RuleID: "team:payments/push-to-main-needs-lead", Client: "codex", Note: "codex: no native prompt; approver route unaffected"}},
	}
	for _, l := range e.Layers {
		opt.Digests[l.Doc.File] = Digest([]byte(l.Doc.File))
	}

	c, err := Compile(e, opt)
	if err != nil {
		tb.Fatalf("Compile: %v", err)
	}

	return c
}

func encoded(tb testing.TB, c *Compiled) []byte {
	tb.Helper()

	data, err := c.Encode()
	if err != nil {
		tb.Fatalf("Encode: %v", err)
	}

	return data
}

// decoded is the policy as the hook has it: compiled, encoded, decoded and bound to the device.
func decoded(tb testing.TB, e *Effective) *Compiled {
	tb.Helper()

	c, err := Decode(encoded(tb, compileOf(tb, e)))
	if err != nil {
		tb.Fatalf("Decode: %v", err)
	}

	if err := c.Bind(testDevice(tb)); err != nil {
		tb.Fatalf("Bind: %v", err)
	}

	return c
}

// direct is the policy without the compiled form, with the members a compilation supplies.
func direct(t *testing.T, e *Effective, c *Compiled) *Policy {
	t.Helper()

	p := compiled(t, e)
	p.Hash, p.BundleVersion = c.PolicyHash, c.BundleVersion
	p.Notes = map[string][]string{"team:payments/push-to-main-needs-lead": {"codex: no native prompt; approver route unaffected"}}

	return p
}

// exampleStacks are the example documents, each in its layer; a document of a lower layer
// lies on the organisation policy of example 2, which its relaxations name. The example set of
// policy-language.md (A.14, schema and examples) is thirteen documents, 01 to 11 with 08a to
// 08c, and every one of them is compared.
func exampleStacks(t *testing.T) map[string]*Effective {
	t.Helper()

	layerOf := map[string]Layer{"08a": LayerTeam, "08b": LayerTeam, "08c": LayerTeam, "09-": LayerRepo, "11-": LayerUser}
	source := func(file string) Source {
		name := filepath.Base(file)
		l, lower := layerOf[name[:3]]

		if !lower {
			l = LayerOrg
		}

		doc, err := Parse(readFile(t, file), Options{File: name, Layer: l})
		if err != nil {
			t.Fatalf("Parse %s: %v", name, err)
		}

		if l != LayerTeam {
			return Source{Doc: doc}
		}

		return Source{Doc: doc, Team: strings.TrimSuffix(name[len("08a-team-"):], ".yaml")} // payments, docs, docs-rejected
	}

	files := glob(t, examplesDir+"/*.yaml")
	if len(files) != 13 {
		t.Fatalf("found %d example policies, want the 13 of policy-language.md A.14", len(files))
	}

	base := examplesDir + "/02-org-approvers.yaml"
	out := map[string]*Effective{}
	all := []Source{source(base)}

	for _, file := range files {
		stack := []Source{source(file)}
		if stack[0].Doc.Layer != LayerOrg {
			stack = append(stack, source(base))
			all = append(all, stack[0])
		}

		out[filepath.Base(file)] = Merge(stack, MergeOptions{RepoTrusted: true})
	}

	out["every lower layer on example 2"] = Merge(all, MergeOptions{RepoTrusted: true})

	return out
}

// roundTripSubjects are the actions of the matcher tests and of the benchmark and those the
// examples speak about, each in an interactive and in an unattended session and on two days.
func roundTripSubjects(t *testing.T) []Subject {
	t.Helper()

	named := subjects()
	list := append(benchSubjects(), pushMain(), readKey(),
		command("publish", "npm", "publish", "--dry-run"), command("publish", "./ops/migrate", "--env", "staging"),
		command("publish", "git", "push", "--force", "origin", "main"), command("read", "git", "status"))

	// Examples 8c and 9: a read of the example env file, a deployment and a notebook.
	envExample := Subject{Now: nov23(), Action: &action.Action{
		Kind: "file_read", Client: "claude-code", NativeTool: "Read", Session: schema.Session{Mode: "interactive"},
		Paths: []schema.PathRef{ref("/home/alice/proj/.env.example", "read", true)}, Fingerprint: pushPrint,
	}}
	notebook := envExample
	notebook.Action = &action.Action{
		Kind: "file_write", Client: "claude-code", NativeTool: "Write", Session: schema.Session{Mode: "interactive"},
		Paths: []schema.PathRef{ref("/home/alice/proj/analysis/x.ipynb", "write", true)}, Fingerprint: pushPrint,
	}
	list = append(list, envExample, notebook, command("publish", "./ops/deploy", "--env", "staging"))

	// Examples 1 and 4: an install command and two queries of the development database.
	install := shell("brew install jq", "local", []string{"install"}, schema.Segment{Program: "brew", Subcommand: "install", Class: "local", Tags: []string{"install"}})
	list = append(list, Subject{Action: &install, Args: [][]string{{"install", "jq"}}, Now: nov23()})

	for _, sql := range []string{`{"sql":"DROP TABLE users"}`, `{"sql":"SELECT * FROM users LIMIT 5"}`} {
		query := call("postgres-dev", "query", "")
		query.MCP.ArgKeys, query.MCP.Args = []string{"sql"}, json.RawMessage(sql)
		list = append(list, subject(query))
	}

	for _, name := range slices.Sorted(maps.Keys(named)) {
		list = append(list, subject(named[name].Action))
		list[len(list)-1].Args = named[name].Args
	}

	out := make([]Subject, 0, 4*len(list))
	for _, s := range list {
		later := on(t, "2026-12-01T10:00:00Z", s)
		out = append(out, in("interactive", s), in("unattended", s), in("interactive", later), in("unattended", later))
	}

	return out
}

func record(t *testing.T, d schema.Decision) []byte {
	t.Helper()

	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// TestDecodedPolicyDecidesTheSame: acceptance criterion 3. An encoded and decoded compiled
// policy gives byte-identical decision records for the example documents, with the index and
// without it.
func TestDecodedPolicyDecidesTheSame(t *testing.T) {
	subjects := roundTripSubjects(t)

	for name, e := range exampleStacks(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := decoded(t, e)
			p := direct(t, e, c)
			var decided []schema.Decision

			for i, s := range subjects {
				want := record(t, Evaluate(s, p))
				if got := record(t, c.Evaluate(s)); !bytes.Equal(got, want) {
					t.Fatalf("subject %d: record of the decoded policy:\n%s\nwant:\n%s", i, got, want)
				}

				if got := record(t, Evaluate(s, c.policy)); !bytes.Equal(got, want) {
					t.Fatalf("subject %d: record of the decoded policy without the index:\n%s\nwant:\n%s", i, got, want)
				}

				var d schema.Decision
				if err := json.Unmarshal(want, &d); err != nil {
					t.Fatal(err)
				}

				decided = append(decided, d)
			}

			for _, gap := range unexercised(e, decided) {
				t.Errorf("%s: the comparison proves nothing for it", gap)
			}
		})
	}
}

// unexercised names every part of the policy that no record shows, so that a Decode that
// drops it would still give equal records: a layer with rules none of which matched, a list of
// unattended rules none of which matched, and a layer with exceptions none of which met a
// subject (an exception is in matched_rules, also when rejected or observed, or exception_id).
func unexercised(e *Effective, records []schema.Decision) []string {
	matched := map[string]bool{}

	for _, d := range records {
		matched[d.ExceptionID] = true
		for _, m := range d.MatchedRules {
			matched[m.RuleID] = true
		}
	}

	seen := func(ids []string) bool { return slices.ContainsFunc(ids, func(id string) bool { return matched[id] }) }

	var out []string

	for _, l := range e.Layers {
		lists := ruleLists(l.Doc)

		for n, list := range lists {
			ids := make([]string, 0, len(list))
			for _, r := range list {
				ids = append(ids, l.Qualifier+r.ID)
			}

			if len(ids) > 0 && !seen(ids) {
				out = append(out, fmt.Sprintf("no subject matched a rule of list %d of layer %s", n, l.Qualifier))
			}
		}

		ids := make([]string, 0, 2*len(l.Doc.Exceptions))
		for _, x := range l.Doc.Exceptions {
			ids = append(ids, l.Qualifier+x.ID, x.ID)
		}

		if len(ids) > 0 && !seen(ids) {
			out = append(out, "no subject met an exception of layer "+l.Qualifier)
		}
	}

	return out
}

// TestEncodeIsStable: equal inputs give equal bytes (NFR-0.10): the order of the sources
// does not show, and decoding and encoding again is the identity.
func TestEncodeIsStable(t *testing.T) {
	docs := []src{
		user(rules(rule("my-pushes-are-fine", "{kind: shell, program: git, subcommand: push}", "auto"))),
		team("payments", rules(rule("push-needs-lead", "{kind: shell, program: git, args_match: [main]}", "{ask: {approvers: leads, timeout: 30m}}"))),
		org(rules(rule("publish-default", "{kind: shell, class: publish}", "ask", "relaxable_by: [team]"))),
	}
	first := encoded(t, compileOf(t, merged(t, docs...)))

	slices.Reverse(docs)
	equal(t, "bytes with the sources reversed", string(encoded(t, compileOf(t, merged(t, docs...)))), string(first))

	c, err := Decode(first)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	equal(t, "bytes after decoding and encoding", string(encoded(t, c)), string(first))
}

// TestCompiledMembers: the document has the members of C.6, and a rule is stored resolved.
func TestCompiledMembers(t *testing.T) {
	e := merged(t,
		team("payments", enforce+"time: {zone: Europe/Berlin}\nrules:\n"+
			rule("push-needs-lead", `{kind: shell, program: [git, "g*"], args_match: [main]}`, "{ask: {approvers: leads, timeout: 30m}}")+
			rule("status-is-fine", "{kind: shell, program: git, subcommand: status, secrets_in_args: any}", "auto", "relaxes: publish-default", "mode: observe")+
			"unattended:\n  rules:\n"+rule("no-fetch", "{host_any_in: internal}", "blocked", "final: true")),
		org(rules(rule("publish-default", "{kind: [shell, mcp_call], class: publish}", "ask", "relaxable_by: [team]"))+
			"hosts: {internal: ['*.corp.example.com']}\nscopes: {deploy: ['${workspace}/deploy/**']}\n"))
	c := compileOf(t, e)

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(encoded(t, c), &doc); err != nil {
		t.Fatal(err)
	}

	equal(t, "members", slices.Sorted(maps.Keys(doc)), []string{
		"allow_classify_downgrade", "bundle_version", "classify", "classify_scope", "compiled_at", "defaults", "exceptions",
		"host_sets", "inputs_digest", "layers", "mcp", "native", "notes", "policy_hash", "policy_mode", "schema", "scopes",
		"secrets", "secruna_version", "settings", "time", "top_layer", "unattended_defaults",
	})
	equal(t, "schema", c.Schema, "secruna.compiled-policy/v1")
	equal(t, "scalars", []any{c.PolicyMode, c.TopLayer, c.BundleVersion}, []any{ModeEnforce, LayerOrg, 12})
	equal(t, "scopes and host sets", []any{c.Scopes, c.HostSets},
		[]any{map[string][]string{"deploy": {"${workspace}/deploy/**"}}, map[string][]string{"internal": {"*.corp.example.com"}}})

	hash, err := Hash(Engine{1, 1, 1}, []HashLayer{
		{Layer: LayerOrg, Qualifier: "org", SHA256: Digest([]byte("org.yaml")), Mode: ModeEnforce},
		{Layer: LayerTeam, Qualifier: "team:payments", SHA256: Digest([]byte("payments.yaml")), Mode: ModeEnforce},
	})
	equal(t, "policy_hash", []any{c.PolicyHash, err}, []any{hash, nil})

	layer, err := json.Marshal(c.Layers[1])
	if err != nil {
		t.Fatal(err)
	}

	equal(t, "the team layer", string(layer), `{"layer":"team","qualifier":"team:payments","sha256":"`+Digest([]byte("payments.yaml"))+
		`","mode":"enforce","zone":"Europe/Berlin","rules":[`+
		`{"id":"team:payments/push-needs-lead","when":{"args_match":["main"],"kind":["shell"],"program":["git","g*"]},`+
		`"then":{"decision":"ask","strictness":2,"route":"approvers:leads","ask":{"approvers":"leads","timeout":1800,"hold":null,`+
		`"two_person":false,"allow_self_approval":false,"on_unreachable":"","context":"","include_diff":false,"grant_validity":null}},`+
		`"reason":"Reason of push-needs-lead.","mode":"enforce","conditions":3,"index":{"kind":["shell"]}},`+
		`{"id":"team:payments/status-is-fine","when":{"kind":["shell"],"program":["git"],"secrets_in_args":"any","subcommand":["status"]},`+
		`"then":{"decision":"auto","strictness":0},"reason":"Reason of status-is-fine.","mode":"observe","relaxes":"org/publish-default",`+
		`"conditions":4,"index":{"kind":["shell"],"program":["git"]}},`+
		`{"id":"team:payments/no-fetch","when":{"host_any_in":["internal"]},"then":{"decision":"blocked","strictness":4},`+
		`"reason":"Reason of no-fetch.","mode":"enforce","final":true,"conditions":1,"index":{},"unattended":true}]}`)
}

// TestOneFileServesEveryWorkspace: the scopes of the file are those of the documents, with
// ${workspace} and ~ as written and without the built-in scopes, because one cache file is
// read by calls of several workspaces. Bind expands them: the same bytes, bound to two
// devices, protect the directories of each and not those of the other.
func TestOneFileServesEveryWorkspace(t *testing.T) {
	t.Parallel()

	data := encoded(t, compileOf(t, merged(t, org(rules(
		rule("no-deploy-writes", "{kind: file_write, path_any_in: deploy}", "blocked"),
		rule("outside", "{kind: file_write, path_not_in: workspace}", "ask"),
		rule("inside", "{kind: file_write, path_in: workspace}", "auto"))+
		"scopes: {deploy: ['${workspace}/deploy/**', '~/ops/**']}\n"))))

	if bytes.Contains(data, []byte("/home/")) {
		t.Error("the file holds a directory of a device")
	}

	for _, device := range []struct {
		home, root string
		want       map[string]string
	}{
		{"/home/alice", "/home/alice/proj", map[string]string{
			"/home/alice/proj/deploy/x": "blocked", "/home/alice/ops/x": "blocked", "/home/alice/proj/x": "auto",
			"/srv/app/deploy/x": "ask", "/home/bob/ops/x": "ask", "/srv/app/x": "ask",
		}},
		{"/home/bob", "/srv/app", map[string]string{
			"/home/alice/proj/deploy/x": "ask", "/home/alice/ops/x": "ask", "/home/alice/proj/x": "ask",
			"/srv/app/deploy/x": "blocked", "/home/bob/ops/x": "blocked", "/srv/app/x": "auto",
		}},
	} {
		ctx := action.PathContext{OS: "linux", Home: device.home}

		builtin, err := action.NewScopes(ctx, []string{device.root}, nil)
		if err != nil {
			t.Fatal(err)
		}

		c, err := Decode(data)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}

		if err := c.Bind(Sets{Builtin: builtin, Paths: ctx, WorkspaceRoots: []string{device.root}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}

		got := map[string]string{}

		for path := range device.want {
			got[path] = c.Evaluate(subject(&action.Action{
				Kind: "file_write", Client: "claude-code", NativeTool: "Write", Session: schema.Session{Mode: "interactive"},
				Paths: []schema.PathRef{ref(path, "write", true)},
			})).Decision
		}

		equal(t, "decisions in "+device.root, got, device.want)
	}
}

// TestCompileRefuses: a policy whose hash cannot be computed, or with a regular expression
// that RE2 refuses, has no compiled form.
func TestCompileRefuses(t *testing.T) {
	good := merged(t, org(rules(rule("r", `{kind: shell, command_regex: "^git\\s"}`, "ask"))))
	engine := Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}
	digests := map[string]string{"org.yaml": Digest(nil)}

	if c, err := Compile(good, CompileOptions{Engine: engine, Digests: digests}); err != nil || c == nil {
		t.Fatalf("Compile = %v, %v; want a compiled policy", c, err)
	}

	for name, tc := range map[string]struct {
		e   *Effective
		opt CompileOptions
	}{
		"no effective policy": {nil, CompileOptions{Engine: engine, Digests: digests}},
		"no digest":           {good, CompileOptions{Engine: engine}},
		"no engine numbers":   {good, CompileOptions{Digests: digests}},
		"command_regex":       {merged(t, org(rules(rule("r", `{command_regex: "a(?=b)"}`, "ask")))), CompileOptions{Engine: engine, Digests: digests}},
		"arg_matches":         {merged(t, org(rules(rule("r", `{mcp: {arg_matches: {sql: "("}}}`, "ask")))), CompileOptions{Engine: engine, Digests: digests}},
	} {
		if c, err := Compile(tc.e, tc.opt); c != nil || !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: Compile = %v, %v; want nil and ErrCompiled", name, c, err)
		}
	}
}

// TestCompileRefusesSharedFileNames: the digests are given by file name, so two documents of
// one name would both be hashed with the digest of one text. Such a policy has no compiled
// form; with a name for each document, a change of either text changes policy_hash.
func TestCompileRefusesSharedFileNames(t *testing.T) {
	t.Parallel()

	engine := Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}
	builtin := src{layer: LayerBuiltin, body: rules(rule("guard", "{kind: shell}", "blocked"))}
	named := func(files ...string) *Effective {
		e := merged(t, builtin, org(rules(rule("a", "{kind: shell}", "ask"))), user(rules(rule("b", "{kind: shell}", "ask"))))
		for i, file := range files {
			e.Layers[i].Doc.File = file
		}

		return e
	}
	digests := map[string]string{"builtin": Digest([]byte("0")), "a.yaml": Digest([]byte("a")), "b.yaml": Digest([]byte("b"))}

	for name, files := range map[string][]string{
		"org and user":     {"builtin", "a.yaml", "a.yaml"},
		"builtin and user": {"builtin", "a.yaml", "builtin"},
	} {
		if c, err := Compile(named(files...), CompileOptions{Engine: engine, Digests: digests}); c != nil || !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: Compile accepted the policy (error %v); want nil and ErrCompiled", name, err)
		}
	}

	hash := func() string {
		c, err := Compile(named("builtin", "a.yaml", "b.yaml"), CompileOptions{Engine: engine, Digests: digests})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}

		return c.PolicyHash
	}

	base := hash()

	for _, file := range []string{"a.yaml", "b.yaml"} {
		was := digests[file]
		if digests[file] = Digest([]byte("changed")); hash() == base {
			t.Errorf("a change of %s leaves policy_hash as it was", file)
		}

		digests[file] = was
	}
}

// Validation must not expand counted repeats into an executable RE2 program (C.6).
// Allocation counts keep this regression deterministic without reading a clock.
func TestCompiledRegexValidationBudget(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pattern string
		valid   bool
		budget  float64
	}{
		{"counted repeat", `[ab]{1000}`, true, 10},
		{"over size limit", strings.Repeat("a", maxPatternBytes+1), false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var valid bool
			allocs := testing.AllocsPerRun(10, func() { valid = validRegex(tc.pattern) })
			t.Logf("validation allocations: %.0f", allocs)
			equal(t, "valid", valid, tc.valid)
			if allocs > tc.budget {
				t.Errorf("validation allocated %.0f objects; budget %.0f", allocs, tc.budget)
			}
		})
	}
}

func TestDecodeRegexValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pattern string
		valid   bool
	}{
		{"repeat", `[ab]{1000}`, true},
		{"unicode", `(?i)\p{Greek}+`, true},
		{"boundary length", strings.Repeat("a", maxPatternBytes), true},
		{"oversized", strings.Repeat("a", maxPatternBytes+1), false},
		{"nested repeat bomb", `(?:a{1000}){1000}`, false},
		{"lookahead", `a(?=b)`, false},
		{"backreference", `(a)\1`, false},
		{"incomplete", `(`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := compileOf(t, merged(t, org(rules(rule("r", "{kind: shell}", "blocked")))))
			for _, when := range []any{
				map[string]any{"command_regex": tc.pattern},
				map[string]any{"mcp": map[string]any{"arg_matches": map[string]string{"sql": tc.pattern}}},
			} {
				data, err := json.Marshal(when)
				if err != nil {
					t.Fatal(err)
				}
				c.Layers[0].Rules[0].When = data
				got, err := Decode(encoded(t, c))
				if tc.valid {
					if got == nil || err != nil {
						t.Fatalf("valid pattern refused: %v", err)
					}
				} else if got != nil || !errors.Is(err, ErrCompiled) {
					t.Fatalf("invalid pattern accepted: error %v", err)
				}
			}
		})
	}
}

// TestDecodeRefuses: a file that is not a compiled policy of this schema is refused, and a
// policy that was not decoded and bound blocks (fail closed).
func TestDecodeRefuses(t *testing.T) {
	good := encoded(t, compileOf(t, merged(t, org(rules(rule("r", "{kind: shell, program: git}", "auto"))))))

	for name, data := range map[string][]byte{
		"empty":            nil,
		"not JSON":         []byte("schema: secruna.compiled-policy/v1"),
		"null":             []byte("null"),
		"another schema":   bytes.Replace(good, []byte("compiled-policy/v1"), []byte("compiled-policy/v2"), 1),
		"unknown member":   bytes.Replace(good, []byte(`{"schema"`), []byte(`{"extra":1,"schema"`), 1),
		"unknown matcher":  bytes.Replace(good, []byte(`"when":{`), []byte(`"when":{"colour":["red"],`), 1),
		"unknown decision": bytes.Replace(good, []byte(`"decision":"auto"`), []byte(`"decision":"maybe"`), 1),
		"unknown layer":    bytes.Replace(good, []byte(`"layer":"org"`), []byte(`"layer":"admin"`), 1),
		"trailing data":    append(slices.Clone(good), []byte("{}")...),
		"cut":              good[:len(good)/2],
		"too large":        append(slices.Clone(good), bytes.Repeat([]byte(" "), maxCompiledBytes)...),
	} {
		if c, err := Decode(data); c != nil || !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: Decode = %v, %v; want nil and ErrCompiled", name, c, err)
		}
	}

	var none *Compiled

	unbound, err := Decode(good)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	for name, c := range map[string]*Compiled{"no policy": none, "not bound": unbound, "empty": {}} {
		equal(t, name, brief(c.Evaluate(pushMain())), "blocked by default/other, enforced true, mode enforce")
	}

	equal(t, "Bind of an empty policy", errors.Is((&Compiled{}).Bind(testDevice(t)), ErrCompiled), true)
	equal(t, "bound", brief(decoded(t, merged(t, org(rules(rule("r", "{kind: shell, program: git}", "auto"))))).Evaluate(pushMain())),
		"auto by org/r, enforced true, mode enforce")
}

// TestDecodeChecksTheFile: the members that Decode cannot compute again are checked. A default
// with another decision word, a relaxable_by that is not a layer, a rule id used twice (also
// by a layer listed with its rules twice) and a classify or registry entry of an unknown layer
// are refused (fail closed). Two layers of one qualifier are allowed: the user document and
// the user exceptions file (C.6). policy_hash is checked by CheckHash (TestCheckHash).
func TestDecodeChecksTheFile(t *testing.T) {
	e := merged(t,
		team("payments", rules(rule("push-asks", "{kind: shell, program: git}", "ask"))),
		org(rules(rule("no-push", "{kind: shell, program: git, subcommand: push}", "blocked", "relaxable_by: [team]"),
			rule("fetch-asks", "{kind: net_fetch}", "ask"))))
	if _, err := Decode(encoded(t, compileOf(t, e))); err != nil {
		t.Fatalf("Decode of the unchanged file: %v", err)
	}

	twoUser := merged(t, user(rules(rule("mine", "{kind: net_fetch}", "ask"))),
		user(enforce+`exceptions:
  - {id: exc-0000dddd, relaxes: fetch-asks, when: {kind: net_fetch}, then: ask, reason: "Local.", granted_at: "2026-11-20", expires: "2026-12-10"}
`), org(rules(rule("fetch-asks", "{kind: net_fetch}", "ask"))))
	twoUser.Layers[2].Doc.File = "exceptions.yaml"

	if c, err := Decode(encoded(t, compileOf(t, twoUser))); err != nil || len(c.Layers) != 3 {
		t.Fatalf("Decode of a user document and a user exceptions file: %v", err)
	}

	for name, change := range map[string]func(c *Compiled){
		"a layer with its rules twice": func(c *Compiled) { c.Layers = append(c.Layers, c.Layers[len(c.Layers)-1]) },
		"a rule id twice":              func(c *Compiled) { c.Layers[0].Rules[1].ID = c.Layers[0].Rules[0].ID },
		"unknown default decision":     func(c *Compiled) { c.Defaults[0]["publish"] = "maybe" },
		"unknown unattended default":   func(c *Compiled) { c.UnattendedDefaults[ranks]["publish"] = "" },
		"relaxable_by not a layer":     func(c *Compiled) { c.Layers[0].Rules[0].RelaxableBy = []Layer{"admin"} },
		"classify layer not a layer": func(c *Compiled) {
			c.Classify = []compiledClassify{{"admin", ClassifyEntry{Program: OneOrMore{"git"}, Subcommand: OneOrMore{}, ArgsMatch: []string{}, Class: "outbound", Tags: []string{}}}}
		},
		"registry layer not a layer": func(c *Compiled) {
			c.MCP[0]["files"] = CompiledServer{Values: map[string]CompiledEntry{"default": {Then: CompiledThen{Decision: DecisionAsk}, Layer: "admin", Qualifier: "org"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := compileOf(t, e)
			change(c)

			if got, err := Decode(encoded(t, c)); got != nil || !errors.Is(err, ErrCompiled) {
				t.Errorf("Decode accepted the file (error %v); want nil and ErrCompiled", err)
			}
		})
	}
}

// TestCheckHash: policy_hash of a decoded file is Hash of the engine numbers of the binary and
// the layers of the file. Another engine number, no engine, and a file whose hash, layer
// digest, layer mode or qualifier was changed alone fail the check (FR-3.8, A.10 rule 4).
func TestCheckHash(t *testing.T) {
	e := merged(t, team("payments", rules(rule("push-asks", "{kind: shell, program: git}", "ask"))),
		org(rules(rule("no-push", "{kind: shell, program: git, subcommand: push}", "blocked"))))
	binary := Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}

	decode := func(change func(c *Compiled)) *Compiled {
		c := compileOf(t, e)
		change(c)

		got, err := Decode(encoded(t, c))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}

		return got
	}

	equal(t, "unchanged", decode(func(*Compiled) {}).CheckHash(binary), nil)

	for name, engine := range map[string]Engine{"another classification table": {1, 2, 1}, "no engine": {}} {
		if err := decode(func(*Compiled) {}).CheckHash(engine); !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: CheckHash = %v; want ErrCompiled", name, err)
		}
	}

	for name, change := range map[string]func(c *Compiled){
		"another policy_hash":  func(c *Compiled) { c.PolicyHash = Digest([]byte("another")) },
		"another layer digest": func(c *Compiled) { c.Layers[1].SHA256 = Digest([]byte("another")) },
		"another layer mode":   func(c *Compiled) { c.Layers[1].Mode = ModeObserve },
		"another qualifier": func(c *Compiled) {
			c.Layers[1].Qualifier = "team:docs"
			c.Layers[1].Rules[0].ID = "team:docs/push-asks"
		},
	} {
		if err := decode(change).CheckHash(binary); !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: CheckHash = %v; want ErrCompiled", name, err)
		}
	}

	var none *Compiled
	equal(t, "no policy", errors.Is(none.CheckHash(binary), ErrCompiled), true)
}

// TestDecodedBuiltinAndExceptionsFile: the policy of a device has the built-in layer and the
// user exceptions file, a second layer of the user. The decoded policy gives the records of the
// evaluation over every rule, the exception of the file decides, a built-in rule holds against
// it, and policy_hash leaves the built-in layer to its engine number.
func TestDecodedBuiltinAndExceptionsFile(t *testing.T) {
	t.Parallel()

	e := merged(t,
		src{layer: LayerBuiltin, body: rules(rule("guard-commands", `{kind: shell, args_match: ["guard pause"]}`, "blocked", "final: true"))},
		org(rules(rule("push-asks", "{kind: shell, program: git, subcommand: push}", "ask", "relaxable_by: [user]"))),
		user(rules(rule("fetch-asks", "{kind: net_fetch}", "ask"))),
		user(enforce+`exceptions:
  - {id: exc-0000eeee, relaxes: push-asks, when: {kind: shell, program: git, subcommand: push}, then: auto,
     reason: "Release rehearsal.", granted_at: "2026-11-20", expires: "2026-12-10"}
  - {id: exc-0000ffff, relaxes: guard-commands, when: {kind: shell, args_match: ["guard pause"]}, then: auto,
     reason: "Local.", granted_at: "2026-11-20", expires: "2026-12-10"}
`))
	e.Layers[3].Doc.File = "exceptions.yaml"

	c := decoded(t, e)
	p := compiledWith(t, e, c)
	push, pause := pushMain(), command("local", "secruna", "guard", "pause")

	for _, s := range []Subject{push, pause, subject(fetch()), command("read", "git", "status"), on(t, "2026-12-11T10:00:00Z", push)} {
		for _, s := range []Subject{s, in("unattended", s)} {
			equal(t, "record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, p))))
		}
	}

	equal(t, "push", brief(c.Evaluate(push)), "auto by user/exc-0000eeee, enforced true, mode enforce")
	equal(t, "push after the exception", brief(c.Evaluate(on(t, "2026-12-11T10:00:00Z", push))), "ask self by org/push-asks, enforced true, mode enforce")
	equal(t, "guard pause", brief(c.Evaluate(pause)), "blocked by builtin/guard-commands, enforced true, mode enforce")
	equal(t, "layers", len(c.Layers), 4)
	equal(t, "CheckHash", c.CheckHash(Engine{1, 1, 1}), nil)

	if err := c.CheckHash(Engine{2, 1, 1}); !errors.Is(err, ErrCompiled) {
		t.Errorf("CheckHash with other built-in rules = %v; want ErrCompiled", err)
	}
}

// TestIndexLeavesOutExceptions: exceptions are indexed like rules. An exception of another
// kind or program is no candidate, one without either always is, and the records are those of
// the evaluation over every exception.
func TestIndexLeavesOutExceptions(t *testing.T) {
	t.Parallel()

	var list strings.Builder

	for i, when := range []string{
		"{kind: shell, program: git}", "{kind: shell, program: npm}", "{kind: net_fetch}", "{kind: shell, program: 'g*'}", "{class: publish}",
	} {
		fmt.Fprintf(&list, "  - {id: exc-0000000%d, relaxes: asks, when: %s, then: auto, reason: \"Local.\", granted_at: \"2026-11-20\", expires: \"2026-12-10\"}\n", i, when)
	}

	e := merged(t, user(enforce+"exceptions:\n"+list.String()), org(rules(rule("asks", "{class: [publish, read, outbound]}", "ask", "relaxable_by: [user]"))))
	c := decoded(t, e)
	p := compiledWith(t, e, c)

	for name, tc := range map[string]struct {
		s    Subject
		want []string
	}{
		"git push":    {pushMain(), []string{"exc-00000000", "exc-00000003", "exc-00000004"}},
		"npm publish": {command("publish", "npm", "publish"), []string{"exc-00000001", "exc-00000003", "exc-00000004"}},
		"fetch":       {subject(fetch()), []string{"exc-00000002", "exc-00000004"}},
		"file read":   {readKey(), []string{"exc-00000004"}},
	} {
		var got []string

		for _, l := range c.index.view(c.policy, tc.s.Action).Effective.Layers {
			for _, x := range l.Doc.Exceptions {
				got = append(got, x.ID)
			}
		}

		equal(t, name+": candidates", got, tc.want)

		for _, s := range []Subject{tc.s, in("unattended", tc.s)} {
			equal(t, name+": record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, p))))
		}
	}
}

// TestDecodeRebuildsTheIndex: the index members of a file are not trusted. A file that
// hides a blocking rule from its kind and program still blocks.
func TestDecodeRebuildsTheIndex(t *testing.T) {
	e := merged(t, org(rules(rule("no-push", "{kind: shell, program: git, subcommand: push}", "blocked"))))
	data := encoded(t, compileOf(t, e))
	forged := bytes.Replace(data, []byte(`"index":{"kind":["shell"],"program":["git"]}`), []byte(`"index":{"kind":["net_fetch"],"program":["curl"]}`), 1)

	if bytes.Equal(forged, data) {
		t.Fatal("the index member was not found in the encoded policy")
	}

	c, err := Decode(forged)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if err := c.Bind(testDevice(t)); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	equal(t, "record", brief(c.Evaluate(pushMain())), "blocked by org/no-push, enforced true, mode enforce")
	equal(t, "index after Decode", c.Layers[0].Rules[0].Index, RuleIndex{Kinds: []string{"shell"}, Programs: []string{"git"}})
}

// TestIndexVisitsCandidatesOnly: A.5.3, complexity. For the 200-rule policy the index leaves
// out rules of other kinds and other programs, never a rule that matches, and the indexed
// evaluation gives the record of the evaluation over every rule.
func TestIndexVisitsCandidatesOnly(t *testing.T) {
	c := decoded(t, benchPolicy(t))
	rules := c.policy.Effective.Layers[0].Doc.Rules
	matcher := c.policy.matchers[0]
	fewer := 0

	for i, s := range benchSubjects() {
		for _, s := range []Subject{s, in("unattended", s)} {
			equal(t, "indexed record", c.Evaluate(s), Evaluate(s, c.policy))
		}

		candidates := c.index.candidates(s.Action)
		if !slices.IsSorted(candidates) || len(slices.Compact(slices.Clone(candidates))) != len(candidates) {
			t.Fatalf("subject %d: candidates %v are not sorted and distinct", i, candidates)
		}

		for n, r := range rules {
			if matcher.Match(r.When, s) && !slices.Contains(candidates, n) {
				t.Errorf("subject %d: rule %s matches and is not a candidate", i, r.ID)
			}
		}

		if len(candidates) > len(rules)/2 {
			t.Errorf("subject %d (%s): %d of %d rules are candidates", i, s.Action.Kind, len(candidates), len(rules))
		}

		fewer += len(rules) - len(candidates)
	}

	if len(rules) != 200 || fewer == 0 {
		t.Errorf("%d rules, %d left out by the index", len(rules), fewer)
	}
}

// TestIndexKeepsRelaxationTargets: step 3 of A.5.3 reads the rule that a relaxation names
// even when that rule does not match the action, so the index never leaves it out.
func TestIndexKeepsRelaxationTargets(t *testing.T) {
	e := merged(t,
		team("payments", rules(rule("git-is-fine", "{kind: shell, program: git}", "auto", "relaxes: fetch-asks"))),
		org(rules(
			rule("fetch-asks", "{kind: net_fetch}", "ask", "relaxable_by: [team]"),
			rule("npm-asks", "{kind: shell, program: npm}", "ask"))+"defaults: {shell: {publish: auto}}\n"))
	c := decoded(t, e)

	for _, s := range []Subject{pushMain(), in("unattended", pushMain()), command("publish", "npm", "publish"), subject(fetch())} {
		equal(t, "indexed record", c.Evaluate(s), Evaluate(s, compiledWith(t, e, c)))
	}

	equal(t, "git push", statuses(c.Evaluate(pushMain())), []string{"team:payments/git-is-fine auto applied"})
	equal(t, "candidates of git push", c.index.candidates(pushMain().Action), []int{0, 2})
}

// TestIndexProgramSpellings: the index compares program and kind as the matcher does, byte
// for byte. A path-qualified, upper-case or ".exe" spelling of a program, and a kind in
// another case, give the record of the evaluation over every rule; a rule that matches one
// of them is always a candidate.
func TestIndexProgramSpellings(t *testing.T) {
	e := merged(t, org(rules(
		rule("no-push", "{kind: shell, program: git, subcommand: push}", "blocked"),
		rule("abs-git-asks", `{kind: shell, program: "/usr/bin/git"}`, "ask"),
		rule("exe-git-asks", `{kind: shell, program: "git.exe"}`, "ask"),
		rule("shell-asks", "{kind: shell}", "ask"))))
	c := decoded(t, e)
	p := compiledWith(t, e, c)

	kind := command("publish", "git", "push")
	kind.Action.Kind = "Shell"

	cases := map[string]struct {
		s    Subject
		want string
	}{
		"git":          {command("publish", "git", "push"), "blocked by org/no-push, enforced true, mode enforce"},
		"/usr/bin/git": {command("publish", "/usr/bin/git", "push"), "blocked by org/no-push, enforced true, mode enforce"},
		"GIT":          {command("publish", "GIT", "push"), "ask self by org/shell-asks, enforced true, mode enforce"},
		"git.exe":      {command("publish", "git.exe", "push"), "ask self by org/exe-git-asks, enforced true, mode enforce"},
		"kind Shell":   {kind, "ask self by default/other, enforced true, mode enforce"},
	}

	for name, tc := range cases {
		for _, s := range []Subject{tc.s, in("unattended", tc.s)} {
			equal(t, name+": indexed record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, p))))

			candidates := c.index.candidates(s.Action)
			for n, r := range c.index.rules {
				if c.policy.matchers[r.layer].Match(r.rule.When, s) && !slices.Contains(candidates, n) {
					t.Errorf("%s: rule %s matches and is not a candidate", name, r.rule.ID)
				}
			}
		}

		equal(t, name, brief(c.Evaluate(in("interactive", tc.s))), tc.want)
	}
}

// TestCompileRemovesRejectedDowngrades: C.6, classify "with rejected downgrades removed"
// (guard-classification §6.8 rule 2, PR-10). An entry that lowers a built-in publish or
// outbound entry is left out unless allow_classify_downgrade permits every entry it lowers
// for its layer; an entry that raises or keeps a class stays, in order.
func TestCompileRemovesRejectedDowngrades(t *testing.T) {
	entry := func(program, sub, class string) ClassifyEntry {
		x := ClassifyEntry{Program: OneOrMore{program}, Subcommand: OneOrMore{}, ArgsMatch: []string{}, Class: class, Tags: []string{}}
		if sub != "" {
			x.Subcommand = OneOrMore{sub}
		}

		return x
	}
	lower := enforce + `classify:
  - {program: git, subcommand: push, class: local}
  - {program: make, subcommand: ship, class: publish}
  - {program: gh, subcommand: issue create, class: read}
`
	pushLocal, makeShip := entry("git", "push", "local"), entry("make", "ship", "publish")
	gitStatus, curl := entry("git", "status", "read"), entry("curl", "", "publish")
	higher := enforce + "classify:\n  - {program: git, subcommand: status, class: read}\n  - {program: curl, class: publish}\n"

	for name, tc := range map[string]struct {
		permit string
		want   []compiledClassify
	}{
		"no permission": {"", nil},
		"git push permitted for the user": {
			"allow_classify_downgrade:\n  - {entry: git.push, by: [user]}\n  - {entry: git.push-force, by: [user]}\n",
			[]compiledClassify{{LayerOrg, gitStatus}, {LayerOrg, curl}, {LayerUser, pushLocal}, {LayerUser, makeShip}},
		},
		"one of the two entries permitted": {"allow_classify_downgrade:\n  - {entry: git.push, by: [user]}\n", nil},
		"git push permitted for the repo":  {"allow_classify_downgrade:\n  - {entry: git.push, by: [repo]}\n  - {entry: git.push-force, by: [repo]}\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.want == nil {
				tc.want = []compiledClassify{{LayerOrg, gitStatus}, {LayerOrg, curl}, {LayerUser, makeShip}}
			}

			c := compileOf(t, merged(t, user(lower), org(higher+tc.permit)))
			equal(t, "classify", c.Classify, tc.want)

			again, err := Decode(encoded(t, c))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}

			equal(t, "bytes after Decode", string(encoded(t, again)), string(encoded(t, c)))
		})
	}
}

// TestCompileRefusesUncheckedDowngrades: without the downgrade check, or when the check
// fails, a policy with an entry that could lower a class has no compiled form (fail closed);
// an entry of the highest class lowers nothing and needs no check.
func TestCompileRefusesUncheckedDowngrades(t *testing.T) {
	opt := CompileOptions{Engine: Engine{1, 1, 1}, Digests: map[string]string{"org.yaml": Digest(nil)}}
	lowering := merged(t, org(enforce+"classify:\n  - {program: git, subcommand: push, class: local}\n"))
	broken := func(LayerClassify) ([]string, error) { return nil, errors.New("the table cannot say") }

	if c, err := Compile(lowering, opt); c != nil || !errors.Is(err, ErrCompiled) {
		t.Errorf("no check: Compile = %v, %v; want nil and ErrCompiled", c, err)
	}

	opt.Downgrades = broken
	if c, err := Compile(lowering, opt); c != nil || !errors.Is(err, ErrCompiled) {
		t.Errorf("a failing check: Compile = %v, %v; want nil and ErrCompiled", c, err)
	}

	opt.Downgrades = nil
	if c, err := Compile(merged(t, org(enforce+"classify:\n  - {program: curl, class: outbound}\n")), opt); err != nil || len(c.Classify) != 1 {
		t.Errorf("an outbound entry without the check: Compile = %v, %v; want the entry kept", c, err)
	}
}

// TestDecodeKeepsAgentHintAndRelaxesLayer: the members that the evaluation does not read and
// the hook does (agent_hint for the BLOCKED message, relaxes_layer for explain) survive
// encoding and decoding. An exception whose relaxes_layer is not the nearest layer of its
// target relaxes the same rule before and after: the target is the nearest layer (A.3).
func TestDecodeKeepsAgentHintAndRelaxesLayer(t *testing.T) {
	e := merged(t,
		user(enforce+`exceptions:
  - {id: exc-0000aaaa, relaxes: push-asks, relaxes_layer: org, when: {kind: shell, program: git}, then: auto,
     reason: "Release rehearsal.", granted_at: "2026-11-20", expires: "2026-12-10"}
`),
		team("payments", rules(rule("push-asks", "{kind: shell, program: git}", "ask", "relaxable_by: [user]"))),
		org(rules(rule("push-asks", "{kind: shell, program: git, subcommand: push}", "blocked", "final: true",
			`agent_hint: "Open a pull request instead."`))))
	c := decoded(t, e)
	p := compiledWith(t, e, c)

	for _, s := range []Subject{pushMain(), in("unattended", pushMain()), command("read", "git", "status")} {
		equal(t, "record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, p))))
	}

	equal(t, "git status", brief(c.Evaluate(command("read", "git", "status"))), "auto by user/exc-0000aaaa, enforced true, mode enforce")

	var hints, layers []string

	for _, l := range c.effective.Layers {
		for _, r := range l.Doc.Rules {
			hints = append(hints, r.AgentHint)
		}

		for _, x := range l.Doc.Exceptions {
			layers = append(layers, x.RelaxesLayer)
		}
	}

	equal(t, "agent hints after Decode", hints, []string{"Open a pull request instead.", ""})
	equal(t, "relaxes_layer after Decode", layers, []string{"org"})
}

// TestDecodedRecordsIgnoreTheDroppedMembers: the members that the compiled form leaves out
// (tags and references of a rule, ticket and granted_by of an exception) are not in a
// decision record, so a policy that sets them gives the record of the evaluation over every
// rule after Decode, for a rule and an exception that decide and for one that is rejected.
func TestDecodedRecordsIgnoreTheDroppedMembers(t *testing.T) {
	e := merged(t,
		user(enforce+`exceptions:
  - {id: exc-0000bbbb, relaxes: push-asks, when: {kind: shell, program: git, subcommand: push}, then: auto,
     reason: "Release rehearsal.", ticket: "REL-1", granted_by: "bob", granted_at: "2026-11-20", expires: "2026-12-10"}
  - {id: exc-0000cccc, relaxes: no-force, when: {kind: shell, program: git, args_match: ["--force"]}, then: auto,
     reason: "Rewrite history.", ticket: "REL-2", granted_by: "bob", granted_at: "2026-11-20", expires: "2026-12-10"}
`),
		org(rules(
			rule("push-asks", "{kind: shell, program: git, subcommand: push}", "ask", "relaxable_by: [user]", "tags: [publish, git]",
				`references: ["https://example.com/policy#push"]`),
			rule("no-force", `{kind: shell, program: git, args_match: ["--force"]}`, "blocked", "final: true", "tags: [history]"))))
	c := decoded(t, e)
	p := compiledWith(t, e, c)

	for _, s := range []Subject{pushMain(), command("publish", "git", "push", "--force"), command("read", "git", "status")} {
		for _, s := range []Subject{s, in("unattended", s)} {
			equal(t, "record", string(record(t, c.Evaluate(s))), string(record(t, Evaluate(s, p))))
		}
	}

	equal(t, "push", brief(c.Evaluate(pushMain())), "auto by user/exc-0000bbbb, enforced true, mode enforce")
	equal(t, "force push", brief(c.Evaluate(command("publish", "git", "push", "--force"))), "blocked by org/no-force, enforced true, mode enforce")
}

// TestBindErrorHoldsNoValue: the error of a policy that Bind cannot compile for the device
// wraps ErrCompiled and does not repeat the value that failed (S2).
func TestBindErrorHoldsNoValue(t *testing.T) {
	c := compileOf(t, merged(t, org(rules(rule("r", "{kind: shell}", "blocked")))))
	c.Scopes = map[string][]string{"broken": {"/marker-4711/["}}

	got, err := Decode(encoded(t, c))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	err = got.Bind(testDevice(t))
	if !errors.Is(err, ErrCompiled) || strings.Contains(err.Error(), "marker-4711") {
		t.Errorf("Bind = %v; want ErrCompiled without the glob", err)
	}
}

// compiledWith is the policy over every rule with the hash and bundle version of c.
func compiledWith(t *testing.T, e *Effective, c *Compiled) *Policy {
	t.Helper()

	p := compiled(t, e)
	p.Hash, p.BundleVersion = c.PolicyHash, c.BundleVersion

	return p
}

// FuzzDecode: Decode never panics and never returns a policy with an error. What it accepts
// encodes to bytes that decode to the same bytes, and after Bind it evaluates to a record
// with a decision (SEC-4). DecodeVerified agrees with it (checkVerified).
func FuzzDecode(f *testing.F) {
	doc, err := Parse(gen.Policy(20, 2, 2), Options{File: "fuzz.json", Layer: LayerOrg})
	if err != nil {
		f.Fatal(err)
	}

	good := encoded(f, compileOf(f, Merge([]Source{{Doc: doc}}, MergeOptions{})))
	device, list := testDevice(f), append(benchSubjects()[:8], pushMain(), readKey())

	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add([]byte("null"))
	f.Add(bytes.Replace(good, []byte(`"layer":"org"`), []byte(`"layer":"user"`), 1))
	f.Add(bytes.Replace(good, []byte(`"when":{`), []byte(`"when":{"a":1,`), 1))

	named := bytes.Replace(good, []byte(`"when":`), []byte(`"title":"Push to main","description":"Why the rule exists.","when":`), 1)
	if c, err := Decode(named); err != nil || bytes.Equal(named, good) || !bytes.Equal(encoded(f, c), named) {
		f.Fatalf("a compiled rule with a title and a description does not round-trip: %v", err)
	}

	f.Add(named)

	f.Fuzz(func(t *testing.T, data []byte) {
		checkVerified(t, data, device, list)

		c, err := Decode(data)
		if err != nil {
			if c != nil || !errors.Is(err, ErrCompiled) {
				t.Fatalf("Decode = %v, %v; want nil and ErrCompiled", c, err)
			}

			return
		}

		first := encoded(t, c)

		again, err := Decode(first)
		if err != nil || !bytes.Equal(encoded(t, again), first) {
			t.Fatalf("the encoded form of an accepted policy does not decode to itself: %v", err)
		}

		if c.Bind(device) == nil && c.Evaluate(pushMain()).Decision == "" {
			t.Fatal("a bound policy gave a record without a decision")
		}
	})
}
