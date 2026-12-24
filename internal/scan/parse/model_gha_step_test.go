// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// stepNodes produces the nodes of one workflow file; files are the other
// unit-relative files the producer may read.
func stepNodes(t *testing.T, path, data string, files map[string]string) Produced {
	t.Helper()
	u := UnitInput{ID: "local/acme", Kind: "repository"}
	f := FileInput{Path: path, Client: "github-actions", Scope: model.ScopeProject, Format: "yaml", Data: []byte(data)}
	read := func(p string, limit int64) ([]byte, error) {
		s, ok := files[p]
		if !ok {
			return nil, fs.ErrNotExist
		}
		if int64(len(s)) > limit {
			s = s[:limit+1]
		}
		return []byte(s), nil
	}
	return ModelWorkflowSteps(context.Background(), u, f, StepInput{ReadFile: read})
}

// stepView is the golden view of one step node: its position, agent fields
// and access gate.
func stepView(n model.Node) string {
	return strings.Join([]string{
		shown(n, "job"), shown(n, "index"), shown(n, "is_agent"), shown(n, "agent"), shown(n, "access_gate"),
	}, " ")
}

func stepViews(p Produced) []string {
	var out []string
	for _, n := range nodesOf(p, KindStep) {
		out = append(out, stepView(n))
	}
	return out
}

// TestStepAgentDetection is criterion 1: the agent action, claude -p, codex
// exec and a gh-aw lock job are agent steps; claude --help is not.
func TestStepAgentDetection(t *testing.T) {
	const wf = `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: review
      - run: claude -p "summarise ${{ github.event.issue.title }}"
      - run: |
          npm ci
          codex exec --full-auto "fix the build"
      - run: claude --help
      - uses: actions/checkout@v4
      - run: gemini --prompt=hi
`
	got := stepViews(stepNodes(t, workflowPath, wf, nil))
	want := []string{
		`"a" 0 true {"id":"anthropics/claude-code-action","kind":"action"} "action_default"`,
		`"a" 1 true {"id":"claude","kind":"cli"} "none"`,
		`"a" 2 true {"id":"codex","kind":"cli"} "none"`,
		`"a" 3 false null null`,
		`"a" 4 false null null`,
		`"a" 5 true {"id":"gemini","kind":"cli"} "none"`,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("steps (-want +got):\n%s", d)
	}
	job := oneJob(t, stepNodes(t, workflowPath, wf, nil))
	if g := shown(job, "agent_steps"); g != "[0,1,2,5]" {
		t.Errorf("agent_steps = %s, want [0,1,2,5]", g)
	}
}

// TestStepGHAwLockJob is criterion 1 for gh-aw: the agentic execution step
// of the agent job of a compiled lock file is an agent step; the same file
// without the gh-aw header is not.
func TestStepGHAwLockJob(t *testing.T) {
	const body = `on: issues
jobs:
  activation:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: agentic_execution
        run: sudo -E awf --allow-domains example.com -- /bin/sh -c 'copilot --add-dir /tmp/'
`
	const path = ".github/workflows/triage.lock.yml"
	got := stepViews(stepNodes(t, path, "# gh-aw-metadata: {\"schema_version\":\"v1\"}\n"+body, nil))
	want := []string{
		`"activation" 0 false null null`,
		`"agent" 0 false null null`,
		`"agent" 1 true {"id":"gh-aw","kind":"gh_aw"} "none"`,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("gh-aw lock steps (-want +got):\n%s", d)
	}
	got = stepViews(stepNodes(t, path, body, nil))
	want[2] = `"agent" 1 false null null`
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("lock file without gh-aw header (-want +got):\n%s", d)
	}
}

// TestStepRefKinds is criterion 2: ref_kind is sha, tag, branch and unknown
// for the four refs of the table (producer rule 1), plus the local and
// docker forms.
func TestStepRefKinds(t *testing.T) {
	cases := []struct{ uses, want string }{
		{"actions/checkout@0123456789abcdef0123456789abcdef01234567", `{"owner":"actions","path":null,"ref":"0123456789abcdef0123456789abcdef01234567","ref_kind":"sha","repo":"checkout"}`},
		{"actions/checkout@v4.1.0", `{"owner":"actions","path":null,"ref":"v4.1.0","ref_kind":"tag","repo":"checkout"}`},
		{"github/codeql-action/init@main", `{"owner":"github","path":"init","ref":"main","ref_kind":"branch","repo":"codeql-action"}`},
		{"acme/tool@feature-x", `{"owner":"acme","path":null,"ref":"feature-x","ref_kind":"unknown","repo":"tool"}`},
		{"acme/tool@" + strings.Repeat("a", 64), `{"owner":"acme","path":null,"ref":"` + strings.Repeat("a", 64) + `","ref_kind":"sha","repo":"tool"}`},
		{"acme/tool@1.2.3-rc.1", `{"owner":"acme","path":null,"ref":"1.2.3-rc.1","ref_kind":"tag","repo":"tool"}`},
		{"acme/tool", `{"owner":"acme","path":null,"ref":null,"ref_kind":"unknown","repo":"tool"}`},
		{"docker://alpine:3", `{"owner":null,"path":"alpine:3","ref":null,"ref_kind":"docker","repo":null}`},
	}
	for _, c := range cases {
		t.Run(c.uses, func(t *testing.T) {
			wf := "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: " + c.uses + "\n"
			steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
			if len(steps) != 1 {
				t.Fatalf("got %d step nodes, want 1", len(steps))
			}
			if g := shown(steps[0], "uses"); g != c.want {
				t.Errorf("uses\n got %s\nwant %s", g, c.want)
			}
		})
	}
}

const compositeAction = `name: review
inputs:
  prompt:
    description: what to ask
  model:
    default: small
runs:
  using: composite
  steps:
    - run: echo start
      shell: bash
    - uses: anthropics/claude-code-action@v1
      with:
        prompt: ${{ inputs.prompt }}
        claude_args: --model ${{ inputs.model }}
`

// TestActionFileIsNotAWorkflow: an action definition has no jobs; its steps
// belong to the calling workflow, so the file alone yields no node and no
// diagnostic. A malformed definition, and a workflow without jobs, still do.
func TestActionFileIsNotAWorkflow(t *testing.T) {
	const actionPath = ".github/actions/review/action.yml"
	for _, tc := range []struct {
		name, path, data string
		want             []string
	}{
		{"composite", actionPath, compositeAction, nil},
		{"composite yaml", ".github/actions/review/action.yaml", compositeAction, nil},
		{"node", actionPath, "runs: {using: node24, main: index.js}\n", nil},
		{"no runs", actionPath, "name: review\n", []string{"action has no valid runs"}},
		{"no using", actionPath, "runs: {steps: []}\n", []string{"action has no valid runs"}},
		{"steps not a list", actionPath, "runs: {using: composite, steps: x}\n", []string{"action has no valid runs"}},
		{"workflow named action", ".github/workflows/action.yml", compositeAction, []string{"jobs is not a mapping"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := stepNodes(t, tc.path, tc.data, nil)
			var got []string
			for _, d := range p.Diagnostics {
				got = append(got, d.Message)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if (len(p.Unparsed) != 0) != (tc.want != nil) {
				t.Errorf("unparsed = %+v, want a record only with a diagnostic", p.Unparsed)
			}
			if tc.path != ".github/workflows/action.yml" && len(p.Nodes) != 0 {
				t.Errorf("an action file yields %d workflow nodes", len(p.Nodes))
			}
		})
	}
}

// TestStepCompositeExpansion is criterion 3: an agent step inside a local
// composite action appears as a step of the calling job, with the caller's
// with bound to the composite's inputs (one level deep).
func TestStepCompositeExpansion(t *testing.T) {
	const wf = `on: issue_comment
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/review
        with:
          prompt: ${{ github.event.comment.body }}
`
	p := stepNodes(t, workflowPath, wf, map[string]string{".github/actions/review/action.yml": compositeAction})
	got := stepViews(p)
	want := []string{
		`"review" 0 false null null`,
		`"review" 1 false null null`,
		`"review" 1 false null null`,
		`"review" 1 true {"id":"anthropics/claude-code-action","kind":"action"} "action_default"`,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Fatalf("steps (-want +got):\n%s", d)
	}
	steps := nodesOf(p, KindStep)
	agent := steps[3]
	checks := map[string]string{
		"with":               `{"claude_args":"--model small","prompt":"${{ github.event.comment.body }}"}`,
		"composite":          `{"index":1,"path":".github/actions/review"}`,
		"workflow":           `".github/workflows/ci.yml"`,
		"workflow_triggers":  `["issue_comment"]`,
		"composite_expanded": `null`,
	}
	for k, w := range checks {
		if g := shown(agent, k); g != w {
			t.Errorf("expanded agent step %s = %s, want %s", k, g, w)
		}
	}
	if g := shown(steps[1], "composite_expanded"); g != "true" {
		t.Errorf("caller step composite_expanded = %s, want true", g)
	}
	exprs := shown(agent, "expressions")
	if !strings.Contains(exprs, `"contexts":["github.event.comment.body"]`) || !strings.Contains(exprs, `"sink":"prompt"`) {
		t.Errorf("expanded agent step expressions do not carry the caller's untrusted prompt: %s", exprs)
	}
	if g := shown(oneJob(t, p), "agent_steps"); g != "[1]" {
		t.Errorf("agent_steps = %s, want [1]", g)
	}
}

// TestStepCompositeUnread fails closed: a local action that cannot be read
// leaves the caller step's is_agent and the job's agent_steps Unknown; a
// remote action is not fetched and its step is no agent step.
func TestStepCompositeUnread(t *testing.T) {
	const wf = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: ./missing
      - uses: acme/remote-composite@v1
`
	p := stepNodes(t, workflowPath, wf, nil)
	steps := nodesOf(p, KindStep)
	if len(steps) != 2 {
		t.Fatalf("got %d step nodes, want 2", len(steps))
	}
	got := []string{
		shown(steps[0], "is_agent"), shown(steps[0], "composite_expanded"),
		shown(steps[1], "is_agent"), shown(steps[1], "composite_expanded"),
		shown(oneJob(t, p), "agent_steps"),
	}
	want := []string{"unknown", "unknown", "false", "null", "unknown"}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("is_agent, composite_expanded of local and remote, agent_steps (-want +got):\n%s", d)
	}
}

// TestStepLocalReusableWorkflow: the steps of a local reusable workflow are
// steps of the calling job with the caller's triggers.
func TestStepLocalReusableWorkflow(t *testing.T) {
	const caller = `on: pull_request_target
jobs:
  call:
    uses: ./.github/workflows/agent.yml
  remote:
    uses: acme/workflows/.github/workflows/agent.yml@v1
`
	const called = `on: workflow_call
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: claude --print "hello"
`
	p := stepNodes(t, workflowPath, caller, map[string]string{".github/workflows/agent.yml": called})
	steps := nodesOf(p, KindStep)
	if len(steps) != 1 {
		t.Fatalf("got %d step nodes, want 1", len(steps))
	}
	got := []string{stepView(steps[0]), shown(steps[0], "workflow_triggers"), shown(steps[0], "reusable")}
	want := []string{
		`"call" 0 true {"id":"claude","kind":"cli"} "none"`, `["pull_request_target"]`,
		`{"job":"run","path":".github/workflows/agent.yml"}`,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("reusable step (-want +got):\n%s", d)
	}
}

// TestStepAccessGate is criterion 4: workflow_if for a job whose if compares
// author_association with MEMBER, action_default for the two actions that
// check write access, none for a raw CLI, widened for a widening input.
func TestStepAccessGate(t *testing.T) {
	cases := []struct{ name, jobIf, step, want string }{
		{"job if member", "if: github.event.comment.author_association == 'MEMBER'", "run: claude -p hi", "workflow_if"},
		{"job if contains", `if: contains(fromJSON('["OWNER","COLLABORATOR"]'), github.event.issue.author_association)`, "run: claude -p hi", "workflow_if"},
		{"job if actor", "if: ${{ github.actor == 'alice' }}", "run: claude -p hi", "workflow_if"},
		{"job if negated", "if: github.event.comment.author_association != 'MEMBER'", "run: claude -p hi", "none"},
		{"claude action", "", "uses: anthropics/claude-code-action@v1", "action_default"},
		{"codex action", "", "uses: openai/codex-action@v1", "action_default"},
		{"raw cli", "", "run: claude -p hi", "none"},
		{"base action", "", "uses: anthropics/claude-code-base-action@v1", "none"},
		{"widened claude", "", "uses: anthropics/claude-code-action@v1\n        with:\n          allowed_non_write_users: '*'", "widened"},
		{"widened codex", "", "uses: openai/codex-action@v1\n        with:\n          allow-users: '*'", "widened"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wf := "on: issue_comment\njobs:\n  a:\n    " + c.jobIf + "\n    runs-on: ubuntu-latest\n    steps:\n      - " + c.step + "\n"
			steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
			if len(steps) != 1 {
				t.Fatalf("got %d step nodes, want 1", len(steps))
			}
			if g := shown(steps[0], "access_gate"); g != strconv.Quote(c.want) {
				t.Errorf("access_gate = %s, want %q", g, c.want)
			}
		})
	}
}

// TestStepAccessGateBooleanStructure checks the boolean structure of the access gate at both gate scopes.
func TestStepAccessGateBooleanStructure(t *testing.T) {
	const member = "github.event.comment.author_association == 'MEMBER'"
	const actor = "github.actor == 'Alice'"
	const roles = `contains(fromJSON('["OWNER","MEMBER"]'), github.event.comment.author_association)`
	cases := []struct {
		name, cond string
		gated      bool
	}{
		{"negated membership", "!" + roles, false},
		{"negated equality", "!(" + member + ")", false},
		{"unconditional bypass", member + " || true", false},
		{"actor bypass", actor + " || github.event.comment.body != ''", false},
		{"left bypass", "true || " + member, false},
		{"nested bypass", "(" + member + " || true) && success()", false},
		{"and before or", member + " && success() || true", false},
		{"or before and", "true || success() && " + member, false},
		{"boolean comparison", "(" + member + ") == false", false},
		{"function argument", "toJSON(" + member + ")", false},
		{"unrelated contains", "contains('MEMBER', github.event.comment.body) && github.event.comment.author_association", false},
		{"reversed contains", "contains(github.event.comment.author_association, 'MEMBER')", false},
		{"untrusted list member", `contains(fromJSON('["MEMBER","NONE"]'), github.event.comment.author_association)`, false},
		{"substring role", "github.event.comment.author_association == 'NOT_MEMBER'", false},
		{"non-array roles", `contains(fromJSON('"MEMBER"'), github.event.comment.author_association)`, false},
		{"invalid roles JSON", `contains(fromJSON('["MEMBER",]'), github.event.comment.author_association)`, false},
		{"empty roles", `contains(fromJSON('[]'), github.event.comment.author_association)`, false},
		{"missing operand", member + " &&", false},
		{"missing parenthesis", "(" + member, false},
		{"extra parenthesis", member + ")", false},
		{"trailing token", member + " extra", false},
		{"interpolated prefix", "prefix ${{ " + member + " }}", false},
		{"interpolated suffix", "${{ " + member + " }} suffix", false},
		{"multiple expressions", "${{ " + member + " }}${{ true }}", false},
		{"depth limit", strings.Repeat("(", 100) + member + strings.Repeat(")", 100), false},
		{"conjunction", member + " && success()", true},
		{"right conjunction", "success() && " + member, true},
		{"both alternatives gated", member + " || " + actor, true},
		{"nested alternatives", "(" + member + " && success()) || (" + actor + " && always())", true},
		{"required outside bypass", "(" + member + " || true) && " + actor, true},
		{"negated unrelated conjunct", "!cancelled() && (" + member + ")", true},
		{"membership", roles, true},
		{"reversed equality", "'MEMBER' == github.event.review.author_association", true},
		{"case insensitive role", "github.event.pull_request.author_association == 'member'", true},
		{"wrapped", "${{ " + member + " }}", true},
	}
	for _, tc := range cases {
		for _, scope := range []string{"job", "step"} {
			t.Run(tc.name+"/"+scope, func(t *testing.T) {
				condition := "if: " + strconv.Quote(tc.cond) + "\n"
				wf := "on: issue_comment\njobs:\n  a:\n"
				if scope == "job" {
					wf += "    " + condition
				}
				wf += "    runs-on: ubuntu-latest\n    steps:\n      - run: claude -p hi\n"
				if scope == "step" {
					wf += "        " + condition
				}
				steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
				if len(steps) != 1 {
					t.Fatalf("got %d steps, want 1", len(steps))
				}
				want := `"none"`
				if tc.gated {
					want = `"workflow_if"`
				}
				if d := cmp.Diff(want, shown(steps[0], "access_gate")); d != "" {
					t.Errorf("access_gate (-want +got):\n%s", d)
				}
			})
		}
	}
}

// TestStepOIDCAndUnparsed: OIDC login steps are listed on the job; a
// workflow that does not parse records step as unparsed.
func TestStepOIDCAndUnparsed(t *testing.T) {
	const wf = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/acme
`
	if g := shown(oneJob(t, stepNodes(t, workflowPath, wf, nil)), "oidc_login_steps"); g != "[1]" {
		t.Errorf("oidc_login_steps = %s, want [1]", g)
	}
	p := stepNodes(t, workflowPath, "on: [push\n", nil)
	if len(p.Unparsed) != 1 || !strings.Contains(strings.Join(p.Unparsed[0].Kinds, ","), KindStep) {
		t.Errorf("unparsed = %+v, want one record naming step", p.Unparsed)
	}
}

// TestParseImportsNoNetwork is criterion 5 (structure): the package does not
// import a network package, so a remote composite cannot be fetched.
func TestParseImportsNoNetwork(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// net/url and net/netip parse text and stay allowed.
	exact := []string{"net", "net/http", "net/rpc", "net/smtp", "crypto/tls", "os/exec"}
	prefixes := []string{"net/http/", "net/rpc/", "golang.org/x/net/", "github.com/google/go-github"}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if slices.Contains(exact, p) || slices.ContainsFunc(prefixes, func(d string) bool { return strings.HasPrefix(p, d) }) {
				t.Errorf("%s imports %s", name, p)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no source file checked")
	}
}

// TestStepCompositeReadOnceAndCapped: a local action
// used many times is read once, and expansion beyond the per-file cap of
// 1000 expanded steps leaves the caller Unknown (expansion_limit) and the
// job's agent_steps Unknown.
func TestStepCompositeReadOnceAndCapped(t *testing.T) {
	var action strings.Builder
	action.WriteString("runs:\n  using: composite\n  steps:\n")
	for range 50 {
		action.WriteString("    - run: echo hi\n      shell: bash\n")
	}
	wf := "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + strings.Repeat("      - uses: ./act\n", 21)
	reads := 0
	read := func(p string, _ int64) ([]byte, error) {
		if p != "act/action.yml" {
			return nil, fs.ErrNotExist
		}
		reads++
		return []byte(action.String()), nil
	}
	u := UnitInput{ID: "local/acme", Kind: "repository"}
	f := FileInput{Path: workflowPath, Client: "github-actions", Scope: model.ScopeProject, Format: "yaml", Data: []byte(wf)}
	p := ModelWorkflowSteps(context.Background(), u, f, StepInput{ReadFile: read})
	if reads != 1 {
		t.Errorf("action.yml read %d times, want 1", reads)
	}
	var callers []model.Node
	expanded := 0
	for _, n := range nodesOf(p, KindStep) {
		if shown(n, "composite") == "null" {
			callers = append(callers, n)
		} else {
			expanded++
		}
	}
	if len(callers) != 21 || expanded != 1000 {
		t.Fatalf("got %d callers and %d expanded steps, want 21 and 1000", len(callers), expanded)
	}
	if r := nodeField(callers[19], "composite_expanded"); r.IsUnknown() {
		t.Errorf("caller 19 composite_expanded is Unknown, want true")
	}
	last := nodeField(callers[20], "composite_expanded")
	if !last.IsUnknown() || last.UnknownReason() != "expansion_limit" {
		t.Errorf("caller 20 composite_expanded = %s (%s), want unknown expansion_limit", show(last), last.UnknownReason())
	}
	if g := shown(oneJob(t, p), "agent_steps"); g != "unknown" {
		t.Errorf("agent_steps = %s, want unknown", g)
	}
}

// TestStepSecretsReferenced: secrets_referenced lists
// only the secret names of a step's expressions (if, run, with, env), as
// written, sorted and distinct without regard to case; other contexts and a
// computed secrets index are not names. A step without one has an empty list.
func TestStepSecretsReferenced(t *testing.T) {
	const wf = `on: issues
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - if: github.ref == 'refs/heads/main' && secrets.Beta != ''
        run: |
          echo "A=${{ secrets.X }}" >> $GITHUB_ENV
          echo "T=${{ github.event.issue.title }}" >> $GITHUB_ENV
          echo "${{ secrets.x }} ${{ secrets[inputs.k] }}"
        env:
          K: ${{ secrets['Alpha'] }}
      - run: echo ${{ github.sha }}
`
	steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
	if len(steps) != 2 {
		t.Fatalf("got %d step nodes, want 2", len(steps))
	}
	for i, want := range []string{`["Alpha","Beta","X"]`, `[]`} {
		if got := shown(steps[i], "secrets_referenced"); got != want {
			t.Errorf("step %d: secrets_referenced = %s, want %s", i, got, want)
		}
	}
}

// TestStepUnpinnedActions: unpinned_actions lists the step's action as in
// uses unless it is pinned: by a commit SHA, as a local path, or as an image
// with a digest. A step without uses has null, and an action that is not known
// is Unknown, never an empty list.
func TestStepUnpinnedActions(t *testing.T) {
	const (
		sha    = "0123456789abcdef0123456789abcdef01234567"
		digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	for _, tt := range []struct {
		step     string
		unpinned bool
		want     string // when not unpinned
	}{
		{step: "uses: acme/setup@v1", unpinned: true},
		{step: "uses: acme/setup@main", unpinned: true},
		{step: "uses: acme/setup@0123456", unpinned: true},
		{step: "uses: acme/setup", unpinned: true},
		{step: "uses: docker://alpine:3", unpinned: true},
		{step: "uses: docker://alpine@" + digest + "-x", unpinned: true},
		{step: "uses: docker://alpine@" + digest + "0", unpinned: true},
		{step: "uses: docker://alpine@" + digest[:len(digest)-1], unpinned: true},
		{step: "uses: docker://alpine@" + digest[:len(digest)-1] + "F", unpinned: true},
		{step: "uses: acme/setup@" + sha, want: "[]"},
		{step: "uses: ./.github/actions/setup", want: "[]"},
		{step: "uses: docker://alpine@" + digest, want: "[]"},
		{step: "uses: acme/setup@${{ inputs.ref }}", want: "unknown"},
		{step: "run: echo ready", want: "null"},
	} {
		t.Run(tt.step, func(t *testing.T) {
			wf := "on: issues\njobs:\n  setup:\n    steps:\n      - " + tt.step + "\n"
			steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
			if len(steps) != 1 {
				t.Fatalf("got %d step nodes, want 1", len(steps))
			}
			want := tt.want
			if tt.unpinned {
				want = "[" + shown(steps[0], "uses") + "]"
			}
			if got := shown(steps[0], "unpinned_actions"); got != want {
				t.Errorf("unpinned_actions = %s, want %s", got, want)
			}
		})
	}
}

// TestStepReusableBindsCallerWith: a local reusable
// workflow is analysed with the caller's with inputs (else the input's
// default) and secrets bound (definition 7).
func TestStepReusableBindsCallerWith(t *testing.T) {
	const caller = `on: issue_comment
jobs:
  call:
    uses: ./.github/workflows/agent.yml
    with:
      prompt: ${{ github.event.comment.body }}
    secrets:
      token: ${{ secrets.ACME_TOKEN }}
`
	const called = `on:
  workflow_call:
    inputs:
      prompt:
        type: string
      model:
        type: string
        default: small
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: claude -p "${{ inputs.prompt }}" --model ${{ inputs.model }}
        env:
          TOKEN: ${{ secrets.token }}
`
	p := stepNodes(t, workflowPath, caller, map[string]string{".github/workflows/agent.yml": called})
	steps := nodesOf(p, KindStep)
	if len(steps) != 1 {
		t.Fatalf("got %d step nodes, want 1", len(steps))
	}
	exprs := shown(steps[0], "expressions")
	if !strings.Contains(exprs, `"contexts":["github.event.comment.body"]`) || !strings.Contains(exprs, `"untrusted":true`) {
		t.Errorf("expressions do not carry the caller's untrusted prompt: %s", exprs)
	}
	checks := map[string]string{
		"run": `"claude -p \"${{ github.event.comment.body }}\" --model small"`,
		"env": `{"TOKEN":"${{ secrets.ACME_TOKEN }}"}`,
	}
	for k, w := range checks {
		if g := shown(steps[0], k); g != w {
			t.Errorf("%s = %s, want %s", k, g, w)
		}
	}
}

// TestStepExpandedLocation: a step taken from another
// file carries the positions of the calling step (or calling job's uses) in
// the node's own file and names the file it came from in source_file.
func TestStepExpandedLocation(t *testing.T) {
	const wf = `on: issue_comment
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/review
        with:
          prompt: hi
  call:
    uses: ./.github/workflows/agent.yml
`
	const called = `on: workflow_call
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: claude -p hi
`
	p := stepNodes(t, workflowPath, wf, map[string]string{
		".github/actions/review/action.yml": compositeAction,
		".github/workflows/agent.yml":       called,
	})
	var got []string
	for _, n := range nodesOf(p, KindStep) {
		got = append(got, strings.Join([]string{
			n.File, shown(n, "source_file"),
			strconv.Itoa(nodeField(n, "index").Loc().Line), strconv.Itoa(nodeField(n, "run").Loc().Line),
		}, " "))
	}
	want := []string{
		workflowPath + ` null 6 0`,
		workflowPath + ` null 7 0`,
		workflowPath + ` ".github/actions/review/action.yml" 7 7`,
		workflowPath + ` ".github/actions/review/action.yml" 7 0`,
		workflowPath + ` ".github/workflows/agent.yml" 11 11`,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("file, source_file, index line, run line (-want +got):\n%s", d)
	}
}

// TestStepUnparsedRunUnknown: a run script that does
// not parse and names an agent CLI is Unknown, not false; one that names no
// agent CLI stays false.
func TestStepUnparsedRunUnknown(t *testing.T) {
	const wf = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: x=$(claude -p "hi"
      - run: echo "unterminated
`
	p := stepNodes(t, workflowPath, wf, nil)
	steps := nodesOf(p, KindStep)
	if len(steps) != 2 {
		t.Fatalf("got %d step nodes, want 2", len(steps))
	}
	got := []string{shown(steps[0], "is_agent"), shown(steps[1], "is_agent"), shown(oneJob(t, p), "agent_steps")}
	if d := cmp.Diff([]string{"unknown", "false", "unknown"}, got); d != "" {
		t.Errorf("is_agent of unparsed scripts, agent_steps (-want +got):\n%s", d)
	}
}

// TestStepCatalogueWidening covers every SCN-603 input and action boundary.
func TestStepCatalogueWidening(t *testing.T) {
	for _, tc := range []struct{ action, input, value, want string }{
		{"anthropics/claude-code-action", "allowed_non_write_users", "'*'", "widened"},
		{"anthropics/claude-code-action", "allowed_non_write_users", "''", "widened"},
		{"anthropics/claude-code-action", "allowed_non_write_users", "false", "widened"},
		{"anthropics/claude-code-action", "allowed_non_write_users", "null", "widened"},
		{"anthropics/claude-code-action", "allowed_bots", "'*'", "widened"},
		{"anthropics/claude-code-action", "allow_fork_prs", "'true'", "widened"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "'false'", "widened"},
		{"openai/codex-action", "allow-users", "'*'", "widened"},
		{"openai/codex-action", "allow-bots", "'true'", "widened"},
		// Unquoted YAML booleans in any spelling the YAML parser types as a
		// boolean are the boolean SCN-603 matches.
		{"anthropics/claude-code-action", "allow_fork_prs", "true", "widened"},
		{"anthropics/claude-code-action", "allow_fork_prs", "True", "widened"},
		{"anthropics/claude-code-action", "allow_fork_prs", "TRUE", "widened"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "false", "widened"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "False", "widened"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "FALSE", "widened"},
		{"openai/codex-action", "allow-bots", "True", "widened"},
		{"openai/codex-action", "allow-bots", "TRUE", "widened"},
		{"anthropics/claude-code-action", "allow_fork_prs", "False", "action_default"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "TRUE", "action_default"},
		{"openai/codex-action", "allow-bots", "FALSE", "action_default"},
		{"anthropics/claude-code-action", "", "", "action_default"},
		{"openai/codex-action", "", "", "action_default"},
		{"anthropics/claude-code-action", "allowed_bots", "Alice", "action_default"},
		{"anthropics/claude-code-action", "allow_fork_prs", "'false'", "action_default"},
		{"anthropics/claude-code-action", "restrict_untrusted_prs", "'true'", "action_default"},
		{"anthropics/claude-code-action", "allow_fork_prs", "'TRUE'", "action_default"},
		{"openai/codex-action", "allow-users", "Alice", "action_default"},
		{"openai/codex-action", "allow-bots", "'*'", "action_default"},
		{"openai/codex-action", "allow-bot-users", "'*'", "action_default"},
		{"openai/codex-action", "allowed_non_write_users", "'*'", "action_default"},
		{"anthropics/claude-code-action", "allow-users", "'*'", "action_default"},
		{"anthropics/claude-code-base-action", "allowed_non_write_users", "'*'", "none"},
		{"acme/action", "allowed_bots", "'*'", "null"},
	} {
		t.Run(tc.action+"/"+tc.input+"/"+tc.value, func(t *testing.T) {
			wf := "on: issue_comment\njobs:\n  a:\n    steps:\n      - uses: " + tc.action + "@v1\n"
			if tc.input != "" {
				wf += "        with:\n          " + tc.input + ": " + tc.value + "\n"
			}
			steps := nodesOf(stepNodes(t, workflowPath, wf, nil), KindStep)
			if len(steps) != 1 {
				t.Fatalf("got %d steps", len(steps))
			}
			want := strconv.Quote(tc.want)
			if tc.want == "null" {
				want = "null"
			}
			if diff := cmp.Diff(want, shown(steps[0], "access_gate")); diff != "" {
				t.Errorf("gate (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRunJobFacts(t *testing.T) {
	data := "on: push\njobs:\n  a:\n    permissions: {issues: write}\n    env: {EXTRA: '${{ secrets.EXTRA }}'}\n    steps:\n      - run: codex exec --yolo\n  b:\n    permissions: {contents: read}\n    steps:\n      - run: claude -p --dangerously-skip-permissions\n"
	f := FileInput{Path: workflowPath, Client: "github-actions", Format: "yaml", Data: []byte(data)}
	u := UnitInput{ID: "local/acme", Files: []FileInput{f}}
	steps := ModelWorkflowSteps(t.Context(), u, f, StepInput{})
	cmds := ModelCommands(t.Context(), u, CommandInput{Nodes: steps.Nodes})
	if len(cmds.Nodes) != 2 {
		t.Fatalf("commands=%d", len(cmds.Nodes))
	}
	for i, n := range cmds.Nodes {
		job, secrets := `"a"`, `["EXTRA"]`
		if i == 1 {
			job, secrets = `"b"`, `[]`
		}
		for k, want := range map[string]string{"workflow": strconv.Quote(workflowPath), "job": job, "index": "0", "workflow_triggers": `["push"]`, "job_reachable_secrets": secrets, "job_secrets_inherit": "false"} {
			if diff := cmp.Diff(want, shown(n, k)); diff != "" {
				t.Errorf("command %d %s (-want +got): %s", i, k, diff)
			}
		}
		if field(t, n, "job_permissions_effective").Kind() != model.KindMap {
			t.Error("missing effective permissions")
		}
	}
}
