// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

const workflowPath = ".github/workflows/ci.yml"

// workflowNodes produces the nodes of one workflow file with the given
// repository default permissions.
func workflowNodes(t *testing.T, data, defaultPerms string) Produced {
	t.Helper()
	u := UnitInput{ID: "local/acme", Kind: "repository"}
	f := FileInput{Path: workflowPath, Client: "github-actions", Scope: model.ScopeProject, Format: "yaml", Data: []byte(data)}
	p := ModelWorkflow(context.Background(), u, f, GHAConfig{DefaultWorkflowPermissions: defaultPerms})
	for _, n := range p.Nodes {
		if n.Unit != "local/acme" || n.File != workflowPath || n.Client != "github-actions" {
			t.Errorf("common fields of %s node: unit %q file %q client %q", n.Kind, n.Unit, n.File, n.Client)
		}
	}
	return p
}

// shown returns the named kind field of n, shown as "unknown", "absent" or
// its JSON text.
func shown(n model.Node, key string) string {
	for _, m := range n.Fields {
		if m.Key == key {
			return show(m.Value)
		}
	}
	return "absent"
}

func nodesOf(p Produced, kind string) []model.Node {
	var out []model.Node
	for _, n := range p.Nodes {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

func oneWorkflow(t *testing.T, p Produced) model.Node {
	t.Helper()
	ws := nodesOf(p, KindWorkflow)
	if len(ws) != 1 {
		t.Fatalf("got %d workflow nodes, want 1 (diagnostics %v)", len(ws), p.Diagnostics)
	}
	return ws[0]
}

func oneJob(t *testing.T, p Produced) model.Node {
	t.Helper()
	js := nodesOf(p, KindJob)
	if len(js) != 1 {
		t.Fatalf("got %d job nodes, want 1 (diagnostics %v)", len(js), p.Diagnostics)
	}
	return js[0]
}

const jobsSuffix = "\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"

// TestWorkflowTriggerForms is criterion 1: the list, string and map forms
// of on normalise to one structure (every event a map with types and
// branches) and yield the classes of scan-engine §4.10 definition 1.
func TestWorkflowTriggerForms(t *testing.T) {
	const bare = `{"branches":null,"types":null}`
	cases := []struct {
		name, on, wantOn, triggers, classes string
	}{
		{
			"list", "on: [push, pull_request_target]",
			`{"pull_request_target":` + bare + `,"push":` + bare + `}`,
			`["push","pull_request_target"]`, `["priv_untrusted","trusted"]`,
		},
		{
			"map with null events", "on:\n  push:\n  pull_request_target:\n",
			`{"pull_request_target":` + bare + `,"push":` + bare + `}`,
			`["push","pull_request_target"]`, `["priv_untrusted","trusted"]`,
		},
		{
			"string", "on: issue_comment",
			`{"issue_comment":` + bare + `}`, `["issue_comment"]`, `["priv_untrusted"]`,
		},
		{
			"map with string filters", "on:\n  issue_comment:\n    types: created\n  push:\n    branches: main\n    paths: [src/**]\n",
			`{"issue_comment":{"branches":null,"types":["created"]},"push":{"branches":["main"],"paths":["src/**"],"types":null}}`,
			`["issue_comment","push"]`, `["priv_untrusted","trusted"]`,
		},
		{
			"map with list filters", "on:\n  pull_request:\n    types: [opened, synchronize]\n    branches: [main, 'release/*']\n",
			`{"pull_request":{"branches":["main","release/*"],"types":["opened","synchronize"]}}`,
			`["pull_request"]`, `["pr"]`,
		},
		{
			"every class", "on: [workflow_call, pull_request_review, schedule, merge_group, discussion]",
			`{"discussion":` + bare + `,"merge_group":` + bare + `,"pull_request_review":` + bare + `,"schedule":` + bare + `,"workflow_call":` + bare + `}`,
			`["workflow_call","pull_request_review","schedule","merge_group","discussion"]`,
			`["pr","priv_untrusted","reusable","trusted","unknown"]`,
		},
		{"absent on is unknown", "name: x", "unknown", "unknown", "unknown"},
		{"scalar event value is unknown", "on:\n  push: 3\n", "unknown", `["push"]`, `["trusted"]`},
		{"number on is unknown", "on: 3", "unknown", "unknown", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := oneWorkflow(t, workflowNodes(t, c.on+jobsSuffix, ""))
			got := []string{shown(w, "on"), shown(w, "triggers"), shown(w, "trigger_classes")}
			want := []string{c.wantOn, c.triggers, c.classes}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("on, triggers, trigger_classes\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestTriggerClassTable checks every event of definition 1 against its class.
func TestTriggerClassTable(t *testing.T) {
	want := map[string]string{
		"pull_request_target": "priv_untrusted", "issue_comment": "priv_untrusted", "issues": "priv_untrusted",
		"discussion": "priv_untrusted", "discussion_comment": "priv_untrusted", "workflow_run": "priv_untrusted",
		"fork": "priv_untrusted", "watch": "priv_untrusted",
		"pull_request": "pr", "pull_request_review": "pr", "pull_request_review_comment": "pr",
		"push": "trusted", "workflow_dispatch": "trusted", "repository_dispatch": "trusted", "schedule": "trusted",
		"workflow_call": "reusable", "release": "unknown", "Push": "unknown",
	}
	for ev, class := range want {
		if got := triggerClass(ev); got != class {
			t.Errorf("triggerClass(%q) = %q, want %q", ev, got, class)
		}
	}
}

// TestPermissionInheritance is criterion 2 and definition 3: job, else
// workflow, else the scan configuration default, else Unknown.
func TestPermissionInheritance(t *testing.T) {
	const noPerms = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	cases := []struct {
		name, yaml, def string
		// scopes are expected effective values; "" means the whole value is Unknown.
		contents, idToken, hasWrite string
		declared                    string
	}{
		{"no permissions anywhere, no default", noPerms, "", "", "", "unknown", "null"},
		{"default write", noPerms, "write", "write", "write", "true", "null"},
		{"default read", noPerms, "read", "read", "read", "false", "null"},
		{"default not read or write", noPerms, "restricted", "", "", "unknown", "null"},
		{
			"workflow map, others none",
			"on: push\npermissions:\n  contents: read\n  issues: write\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
			"", "read", "none", "true", "null",
		},
		{
			"job overrides workflow",
			"on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n",
			"write", "read", "none", "false", `{"contents":"read"}`,
		},
		{
			"job read-all over default write",
			"on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions: read-all\n",
			"write", "read", "read", "false", `"read-all"`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			j := oneJob(t, workflowNodes(t, c.yaml, c.def))
			eff := field(t, j, "permissions_effective")
			if c.contents == "" {
				if !eff.IsUnknown() {
					t.Fatalf("permissions_effective = %s, want Unknown", eff)
				}
			} else {
				for scope, want := range map[string]string{"contents": c.contents, "id-token": c.idToken} {
					v, st := eff.Get(scope)
					if s, _ := v.Str(); st != model.StatusFound || s != want {
						t.Errorf("permissions_effective/%s = %s (%v), want %q", scope, v, st, want)
					}
				}
			}
			if got := shown(j, "has_write"); got != c.hasWrite {
				t.Errorf("has_write = %s, want %s", got, c.hasWrite)
			}
			if got := shown(j, "permissions_declared"); got != c.declared {
				t.Errorf("permissions_declared = %s, want %s", got, c.declared)
			}
		})
	}
}

// TestPermissionMapMembers checks the full effective map, including the
// repository default that passes through effectivePermissions twice.
func TestPermissionMapMembers(t *testing.T) {
	const noPerms = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	cases := []struct {
		name, yaml, defaultPerms, base string
		overrides                      map[string]string
	}{
		{
			"workflow map", "permissions: {contents: read, issues: write}\n" + noPerms,
			"", "none",
			map[string]string{"contents": "read", "issues": "write"},
		},
		{
			"job map", "permissions: write-all\n" + noPerms + "    permissions: {contents: read}\n",
			"write", "none",
			map[string]string{"contents": "read"},
		},
		{"default read", noPerms, "read", "read", nil},
		{"default write", noPerms, "write", "write", nil},
		{
			"invalid scope level", noPerms + "    permissions: {contents: maybe}\n",
			"write", "none",
			map[string]string{"contents": "unknown"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			j := oneJob(t, workflowNodes(t, c.yaml, c.defaultPerms))
			eff := field(t, j, "permissions_effective")
			members := eff.Members()
			if eff.Kind() != model.KindMap || eff.Len() != 17 || len(members) != 17 {
				t.Fatalf("effective map: kind %v, Len %d, members %d; want map with 17 scopes",
					eff.Kind(), eff.Len(), len(members))
			}
			want := make(map[string]string, len(permissionScopes))
			for _, scope := range permissionScopes {
				want[scope] = c.base
			}
			for scope, level := range c.overrides {
				want[scope] = level
			}
			got := make(map[string]string, len(members))
			for _, m := range members {
				if _, exists := got[m.Key]; exists {
					t.Errorf("duplicate effective scope %q", m.Key)
				}
				level, ok := m.Value.Str()
				wantStatus := model.StatusFound
				if m.Value.IsUnknown() {
					level, wantStatus = "unknown", model.StatusUnknown
				} else if !ok || m.Value.Kind() != model.KindString {
					t.Errorf("scope %s has kind %v, want string or Unknown", m.Key, m.Value.Kind())
				}
				got[m.Key] = level
				v, status := eff.Get(m.Key)
				if status != wantStatus || show(v) != show(m.Value) {
					t.Errorf("Get(%q) disagrees with Members: status %v, want %v", m.Key, status, wantStatus)
				}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("effective permission members (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPermissionShorthands is criterion 3: {} gives every scope none and no
// write, write-all every scope write; an unparsable declaration is Unknown.
func TestPermissionShorthands(t *testing.T) {
	cases := []struct {
		perms, declared, scope, hasWrite string
	}{
		{"{}", "{}", "none", "false"},
		{"write-all", `"write-all"`, "write", "true"},
		{"read-all", `"read-all"`, "read", "false"},
		{"admin", "unknown", "", "unknown"},
		{"[contents]", "unknown", "", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.perms, func(t *testing.T) {
			data := "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions: " + c.perms + "\n"
			j := oneJob(t, workflowNodes(t, data, "write"))
			if got := shown(j, "permissions_declared"); got != c.declared {
				t.Errorf("permissions_declared = %s, want %s", got, c.declared)
			}
			if got := shown(j, "has_write"); got != c.hasWrite {
				t.Errorf("has_write = %s, want %s", got, c.hasWrite)
			}
			eff := field(t, j, "permissions_effective")
			if c.scope == "" {
				if !eff.IsUnknown() {
					t.Errorf("permissions_effective = %s, want Unknown", eff)
				}
				return
			}
			if eff.Len() != len(permissionScopes) {
				t.Errorf("permissions_effective has %d scopes, want %d", eff.Len(), len(permissionScopes))
			}
			for _, m := range eff.Members() {
				if s, _ := m.Value.Str(); s != c.scope {
					t.Errorf("scope %s = %s, want %s", m.Key, m.Value, c.scope)
				}
			}
		})
	}
	// A map with a bad value: that scope is Unknown, has_write is Unknown
	// unless another scope writes.
	data := "on: push\npermissions:\n  contents: maybe\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	j := oneJob(t, workflowNodes(t, data, ""))
	if got := shown(j, "has_write"); got != "unknown" {
		t.Errorf("has_write with an unknown scope value = %s, want unknown", got)
	}
	w := oneWorkflow(t, workflowNodes(t, data, ""))
	if got := shown(w, "permissions"); got != `{"contents":"maybe"}` {
		t.Errorf("workflow permissions = %s", got)
	}
}

// TestJobFields covers runs_on, self_hosted, env, secrets_inherit (criterion
// 4), uses and steps_count.
func TestJobFields(t *testing.T) {
	data := `name: CI
on: push
env:
  LEVEL: wf
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
  hosted:
    name: Hosted
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    env:
      A: "1"
    steps:
      - run: a
      - run: b
  own:
    runs-on: [self-hosted, linux]
    steps: []
  custom:
    runs-on: big-box
    env: ${{ fromJSON(vars.E) }}
    steps: nope
`
	p := workflowNodes(t, data, "")
	w := oneWorkflow(t, p)
	if got := []string{shown(w, "name"), shown(w, "env"), shown(w, "is_reusable")}; !reflect.DeepEqual(got,
		[]string{`"CI"`, `{"LEVEL":"wf"}`, "false"}) {
		t.Errorf("workflow name, env, is_reusable = %q", got)
	}
	keys := []string{"workflow", "id", "name", "if", "runs_on", "self_hosted", "env", "secrets_inherit", "uses", "steps_count"}
	want := map[string][]string{
		"call": {
			`".github/workflows/ci.yml"`, `"call"`, "null", "null", "null", "unknown", "{}", "true",
			`"./.github/workflows/reusable.yml"`, "0",
		},
		"hosted": {
			`".github/workflows/ci.yml"`, `"hosted"`, `"Hosted"`, `"github.event_name == 'push'"`,
			`"ubuntu-latest"`, "false", `{"A":"1"}`, "false", "null", "2",
		},
		"own":    {`".github/workflows/ci.yml"`, `"own"`, "null", "null", `["self-hosted","linux"]`, "true", "{}", "false", "null", "0"},
		"custom": {`".github/workflows/ci.yml"`, `"custom"`, "null", "null", `"big-box"`, "unknown", "unknown", "false", "null", "unknown"},
	}
	jobs := nodesOf(p, KindJob)
	if len(jobs) != len(want) {
		t.Fatalf("got %d jobs, want %d", len(jobs), len(want))
	}
	order := []string{}
	for _, j := range jobs {
		id := strings.Trim(shown(j, "id"), `"`)
		order = append(order, id)
		got := make([]string, len(keys))
		for i, k := range keys {
			got[i] = shown(j, k)
		}
		if !reflect.DeepEqual(got, want[id]) {
			t.Errorf("job %s fields %v\n got %q\nwant %q", id, keys, got, want[id])
		}
	}
	if !reflect.DeepEqual(order, []string{"call", "hosted", "own", "custom"}) {
		t.Errorf("jobs not in document order: %v", order)
	}
	reusable := oneWorkflow(t, workflowNodes(t, "on:\n  workflow_call:\n"+jobsSuffix, ""))
	if got := shown(reusable, "is_reusable"); got != "true" {
		t.Errorf("is_reusable of a workflow_call workflow = %s", got)
	}
}

// TestReachableSecrets is criterion 5 and definition 4: secrets in workflow,
// job and step env and with, sorted and distinct, without GITHUB_TOKEN and
// the agent credential inputs.
func TestReachableSecrets(t *testing.T) {
	data := `on: issue_comment
env:
  WF: ${{ secrets.WF_SECRET }}
  TOKEN: ${{ secrets.GITHUB_TOKEN }}
jobs:
  agent:
    runs-on: ubuntu-latest
    env:
      JOB: "${{ secrets.JOB_SECRET }} and ${{ secrets['QUOTED_SECRET'] }}"
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          claude_code_oauth_token: ${{ secrets.OAUTH }}
          github_token: ${{ secrets.github_token }}
          prompt: review ${{ secrets.WITH_SECRET }}
        env:
          STEP: ${{ secrets.STEP_SECRET }}
          AGAIN: ${{ secrets.JOB_SECRET }}
      - run: echo ${{ secrets.RUN_ONLY }}
  plain:
    runs-on: ubuntu-latest
    steps:
      - run: make
`
	p := workflowNodes(t, data, "")
	got := map[string]string{}
	for _, j := range nodesOf(p, KindJob) {
		got[strings.Trim(shown(j, "id"), `"`)] = shown(j, "reachable_secrets")
	}
	want := map[string]string{
		"agent": `["JOB_SECRET","QUOTED_SECRET","STEP_SECRET","WF_SECRET","WITH_SECRET"]`,
		"plain": `["WF_SECRET"]`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reachable_secrets\n got %v\nwant %v", got, want)
	}
	// The whole secrets object reaches every secret: "*" (fail closed).
	whole := oneJob(t, workflowNodes(t, "on: push\njobs:\n  j:\n    runs-on: x\n    env:\n      ALL: ${{ toJSON(secrets) }}\n", ""))
	if got := shown(whole, "reachable_secrets"); got != `["*"]` {
		t.Errorf("toJSON(secrets) reachable_secrets = %s, want [\"*\"]", got)
	}
}

// TestReachableSecretsDebt covers the earlier defects of definition 4:
// secrets: inherit reaches every secret; the credential inputs
// are excluded only on an agent action step; the secrets
// context and the input names match case-insensitively.
func TestReachableSecretsDebt(t *testing.T) {
	data := `on: push
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/deploy@v1
        with:
          anthropic_api_key: ${{ secrets.DEPLOY_KEY }}
          google_api_key: ${{ secrets.GOOGLE_KEY }}
      - uses: Anthropics/Claude-Code-Action@v1
        with:
          Anthropic_Api_Key: ${{ secrets.AGENT_KEY }}
          prompt: ${{ secrets.PROMPT_SECRET }}
  cased:
    runs-on: ubuntu-latest
    env:
      A: ${{ Secrets.UPPER_CONTEXT }}
      B: ${{ SECRETS['BRACKET'] }}
      C: ${{ Secrets.GITHUB_TOKEN }}
  whole:
    runs-on: ubuntu-latest
    env:
      ALL: ${{ toJSON(Secrets) }}
`
	got := map[string]string{}
	for _, j := range nodesOf(workflowNodes(t, data, ""), KindJob) {
		got[strings.Trim(shown(j, "id"), `"`)] = shown(j, "reachable_secrets")
	}
	want := map[string]string{
		"call":   `["*"]`,
		"deploy": `["DEPLOY_KEY","GOOGLE_KEY","PROMPT_SECRET"]`,
		"cased":  `["BRACKET","UPPER_CONTEXT"]`,
		"whole":  `["*"]`,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("reachable_secrets (-want +got):\n%s", diff)
	}
}

// TestReachableSecretsCase: secret names are case-insensitive, so spellings
// that differ only in case are one secret, whatever level refers to it, shown
// in the spelling that sorts first.
func TestReachableSecretsCase(t *testing.T) {
	data := `on: push
env:
  A: ${{ secrets.Foo }}
jobs:
  j:
    runs-on: x
    env:
      B: ${{ secrets.foo_bar }}
      C: ${{ secrets.foo }}
    steps:
      - uses: acme/deploy@v1
        with:
          key: ${{ secrets.FOO }}
        env:
          D: ${{ secrets['FOO_BAR'] }}
`
	if got := shown(oneJob(t, workflowNodes(t, data, "")), "reachable_secrets"); got != `["FOO","FOO_BAR"]` {
		t.Errorf("reachable_secrets = %s, want [\"FOO\",\"FOO_BAR\"]", got)
	}
}

// TestJobExpressionValues: an expression is kept as written in if and
// runs_on, and never decides self_hosted or the permissions; steps_count
// counts a step that is not a mapping, whose job then has unknown
// agent_steps and an Unparsed record.
func TestJobExpressionValues(t *testing.T) {
	data := `on: push
jobs:
  j:
    if: ${{ github.ref == 'x' }}
    runs-on: ${{ matrix.os }}
    permissions: ${{ fromJSON(vars.P) }}
    steps:
      - run: make
      - nope
`
	u, f := UnitInput{ID: "local/acme"}, FileInput{Path: workflowPath, Data: []byte(data)}
	p := ModelWorkflowSteps(t.Context(), u, f, StepInput{GHA: GHAConfig{DefaultWorkflowPermissions: "read"}})
	j := oneJob(t, p)
	want := map[string]string{
		"if": `"${{ github.ref == 'x' }}"`, "runs_on": `"${{ matrix.os }}"`, "self_hosted": "unknown",
		"permissions_declared": "unknown", "permissions_effective": "unknown", "has_write": "unknown",
		"steps_count": "2", "agent_steps": "unknown",
	}
	got := map[string]string{}
	for k := range want {
		got[k] = shown(j, k)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("job fields (-want +got):\n%s", diff)
	}
	if len(p.Unparsed) != 1 || !reflect.DeepEqual(p.Unparsed[0].Kinds, []string{KindStep, model.KindCIStep}) {
		t.Errorf("unparsed = %+v, want one record of the step kinds", p.Unparsed)
	}
}

// TestReachableSecretsExpressions reads references with the expression lexer:
// a string literal is no reference and cannot end the expression, a
// multi-line scalar is one text, and what does not lex but names the secrets
// context reaches every secret.
func TestReachableSecretsExpressions(t *testing.T) {
	cases := []struct{ name, value, want string }{
		{"name in a string literal", `${{ format('{0}', 'secrets.X') }}`, `[]`},
		{"text outside an expression", `secrets.X`, `[]`},
		{"braces in a string literal", `${{ format('}}{0}', secrets.A) }}`, `["A"]`},
		{"two expressions", `${{ secrets.B }}-${{ secrets.A }}`, `["A","B"]`},
		{"folded scalar", ">-\n        ${{ secrets.A ||\n        secrets.B }}", `["A","B"]`},
		{"literal scalar", "|\n        ${{\n          secrets.A\n        }}", `["A"]`},
		{"property of another context", `${{ inputs.secrets.A }}`, `[]`},
		{"computed name", `${{ secrets[format('A_{0}', matrix.env)] }}`, `["*"]`},
		{"every secret", `${{ join(secrets.*, ' ') }}`, `["*"]`},
		{"unterminated", `${{ secrets.A`, `["*"]`},
		{"does not lex", `${{ Secrets.A ? 1 }}`, `["*"]`},
		{"does not lex, no secrets", `${{ github.sha ? 1 }}`, `[]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			j := oneJob(t, workflowNodes(t, "on: push\njobs:\n  j:\n    runs-on: x\n    env:\n      V: "+c.value+"\n", ""))
			if got := shown(j, "reachable_secrets"); got != c.want {
				t.Errorf("reachable_secrets = %s, want %s", got, c.want)
			}
		})
	}
}

// TestWorkflowGHAwMetadata: gh_aw is the metadata object of a gh-aw lock
// file's header, null for any other workflow, and Unknown when the header
// does not hold a JSON object.
func TestWorkflowGHAwMetadata(t *testing.T) {
	const lock = ".github/workflows/triage.lock.yml"
	tok := syntheticToken()
	cases := []struct{ name, path, header, want string }{
		{"lock file", lock, `# gh-aw-metadata: {"schema_version":"v1","frontmatter_hash":"ab12"}`, `{"frontmatter_hash":"ab12","schema_version":"v1"}`},
		{"CRLF", lock, "# gh-aw-metadata: {\"schema_version\":\"v1\"}\r", `{"schema_version":"v1"}`},
		{"not a lock file", workflowPath, `# gh-aw-metadata: {"schema_version":"v1"}`, "null"},
		{"lock file without header", lock, "# generated", "null"},
		{"malformed", lock, `# gh-aw-metadata: {"schema_version":`, "unknown"},
		{"empty", lock, "# gh-aw-metadata:", "unknown"},
		{"not an object", lock, `# gh-aw-metadata: "v1"`, "unknown"},
		{"secret", lock, `# gh-aw-metadata: {"k":"` + tok + `"}`, `{"k":"<secret:` + secretPattern(t, tok) + `>"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := FileInput{Path: c.path, Client: "github-actions", Data: []byte("# head\n" + c.header + "\non: push" + jobsSuffix)}
			w := oneWorkflow(t, ModelWorkflow(t.Context(), UnitInput{ID: "local/acme"}, f, GHAConfig{}))
			if got := shown(w, "gh_aw"); got != c.want {
				t.Fatalf("gh_aw = %s, want %s", got, c.want)
			}
			v := field(t, w, "gh_aw")
			if c.want != "null" && v.Loc().Line != 2 {
				t.Errorf("gh_aw at line %d, want 2", v.Loc().Line)
			}
			for _, m := range v.Members() {
				if l := m.Value.Loc(); l.Line != 2 || l.Col <= len("# gh-aw-metadata: {") {
					t.Errorf("gh_aw/%s at %d:%d, want its place on line 2", m.Key, l.Line, l.Col)
				}
			}
		})
	}
}

// TestDuplicateJobIDs: a repeated job id is one job, the last one, and is
// reported.
func TestDuplicateJobIDs(t *testing.T) {
	p := workflowNodes(t, "on: push\njobs:\n  a:\n    runs-on: x\n    permissions: read-all\n  a:\n    runs-on: y\n    permissions: write-all\n", "")
	j := oneJob(t, p)
	if got := shown(j, "runs_on") + shown(j, "has_write"); got != `"y"true` {
		t.Errorf("runs_on, has_write = %s, want those of the last job", got)
	}
	if len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeDuplicateKey || p.Diagnostics[0].Line != 6 {
		t.Errorf("diagnostics = %+v, want one duplicate_key at line 6", p.Diagnostics)
	}
}

// TestJobIDSecret: a job whose id holds a secret cannot be named, so it is
// not assessed; the other jobs are.
func TestJobIDSecret(t *testing.T) {
	tok := syntheticToken()
	data := "on: push\njobs:\n  " + tok + ":\n    steps:\n      - run: claude -p hi\n  b:\n    steps:\n      - run: make\n"
	p := ModelWorkflowSteps(t.Context(), UnitInput{ID: "local/acme"}, FileInput{Path: workflowPath, Data: []byte(data)}, StepInput{})
	if got := shown(oneJob(t, p), "id"); got != `"b"` {
		t.Errorf("job id = %s, want b", got)
	}
	if n := len(nodesOf(p, KindStep)); n != 1 {
		t.Errorf("%d step nodes, want 1", n)
	}
	want := []string{KindJob, KindStep, model.KindCIJob, model.KindCIStep}
	if len(p.Unparsed) != 1 || !reflect.DeepEqual(p.Unparsed[0].Kinds, want) {
		t.Errorf("unparsed = %+v, want kinds %v", p.Unparsed, want)
	}
	if len(p.Diagnostics) != 1 || p.Diagnostics[0].Line != 3 || strings.Contains(strings.Join(diagMessages(p.Diagnostics), " "), tok[3:]) {
		t.Error("want one diagnostic at line 3 without the id") // not printed: it may hold the token
	}
}

// TestWorkflowSecretsRedacted is producer rule 4 (scan-engine §3.4) for
// the workflow and job nodes: a literal token in env{} or in
// a declared permissions map is a secret probe and is nowhere in clear. The
// token is built at runtime (no literal token in the source).
func TestWorkflowSecretsRedacted(t *testing.T) {
	tok := syntheticToken()
	p := "<secret:" + secretPattern(t, tok) + ">"
	data := "on: push\nenv:\n  WF_KEY: " + tok + "\npermissions:\n  contents: " + tok + "\n" +
		"jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      JOB_KEY: \"x " + tok + "\"\n" +
		"    permissions:\n      issues: " + tok + "\n"
	out := workflowNodes(t, data, "")
	w, j := oneWorkflow(t, out), oneJob(t, out)
	got := []string{shown(w, "env"), shown(w, "permissions"), shown(j, "env"), shown(j, "permissions_declared")}
	if strings.Contains(strings.Join(got, " "), tok[3:]) {
		t.Fatal("token in clear in a workflow or job node") // not printed: it holds the token
	}
	want := []string{
		`{"WF_KEY":"` + p + `"}`, `{"contents":"` + p + `"}`, `{"JOB_KEY":"` + p + `"}`, `{"issues":"` + p + `"}`,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("workflow env, permissions, job env, permissions_declared (-want +got):\n%s", diff)
	}
	if got := shown(j, "has_write"); got != "unknown" {
		t.Errorf("has_write with a redacted scope level = %s, want unknown", got)
	}
}

// TestWorkflowUnparsed: a file that does not parse, or whose root or jobs
// have another shape, yields Unparsed records and a diagnostic, never an
// empty clean model.
func TestWorkflowUnparsed(t *testing.T) {
	cases := []struct {
		name, data string
		kinds      []string
		workflows  int
	}{
		{"syntax error", "on: [push\n", []string{KindWorkflow, KindJob, model.KindCIPipeline, model.KindCIJob}, 0},
		{"root is a list", "- a\n- b\n", []string{KindWorkflow, KindJob, model.KindCIPipeline, model.KindCIJob}, 0},
		{"jobs not a map", "on: push\njobs: [a]\n", []string{KindJob, model.KindCIJob}, 1},
		{"job not a map", "on: push\njobs:\n  a: 3\n", []string{KindJob, model.KindCIJob}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := workflowNodes(t, c.data, "")
			if len(p.Unparsed) != 1 || !reflect.DeepEqual(p.Unparsed[0].Kinds, c.kinds) || p.Unparsed[0].Path != workflowPath {
				t.Errorf("unparsed = %+v, want kinds %v", p.Unparsed, c.kinds)
			}
			if len(p.Diagnostics) == 0 {
				t.Error("no diagnostic")
			}
			if n := len(nodesOf(p, KindWorkflow)); n != c.workflows {
				t.Errorf("%d workflow nodes, want %d", n, c.workflows)
			}
			if strings.Contains(strings.Join(diagMessages(p.Diagnostics), " "), "[a]") {
				t.Error("diagnostic echoes the input")
			}
		})
	}
}

func diagMessages(ds []Diagnostic) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.Message
	}
	return out
}
