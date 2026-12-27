// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	builtin "github.com/secruna/secruna/rules"
)

// checkoutParams are the params of rules/SCN-602.yaml.
func checkoutParams() map[string]any {
	return map[string]any{
		"triggers":          []any{"pull_request_target", "workflow_run"},
		"head_ref_contexts": "gha_head_ref_contexts",
		"agent_actions":     "gha_agent_actions",
		"agent_clis":        "gha_agent_clis",
	}
}

func checkoutLists() rules.DataLists {
	lists := map[string][]string{}
	for _, name := range []string{"gha_head_ref_contexts", "gha_agent_actions", "gha_agent_clis"} {
		lists[name] = rules.BuiltinListValues(name)
	}
	return rules.NewDataLists(lists)
}

// checkoutInput models one workflow file with the GHA step producer.
func checkoutInput(t *testing.T, workflow string) rules.DetectInput {
	t.Helper()
	return checkoutInputFiles(t, workflow, nil)
}

// checkoutInputFiles is checkoutInput with the local actions and reusable
// workflows the workflow uses, by path.
func checkoutInputFiles(t *testing.T, workflow string, files map[string]string) rules.DetectInput {
	t.Helper()
	read := func(path string, _ int64) ([]byte, error) {
		if data, ok := files[path]; ok {
			return []byte(data), nil
		}
		return nil, fs.ErrNotExist
	}
	u := parse.UnitInput{ID: "local/acme-app", Kind: "repository", OS: "linux", Mode: "local"}
	f := parse.FileInput{
		Path: ".github/workflows/agent.yml", Client: "github-actions", Scope: model.ScopeProject,
		Format: "yaml", Parsed: true, Size: int64(len(workflow)), Data: []byte(workflow),
	}
	p := parse.ModelWorkflowSteps(t.Context(), u, f, parse.StepInput{ReadFile: read})
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: "SCN-602", Version: 1}, Unit: u.ID, Nodes: model.NewIndex(p.Nodes...),
		Params: checkoutParams(), Lists: checkoutLists(),
	}
}

// hitView is the part of a hit the tests compare.
func hitView(h rules.DetectHit) string {
	ev := func(k string) string {
		v, ok := h.Evidence[k]
		if !ok {
			return "<none>"
		}
		if s, isStr := v.Str(); isStr {
			return s
		}
		return v.String()
	}
	return fmt.Sprintf("%s:%d job=%s agent=%s kind=%s path=%s refuses=%s trigger=%s ref=%s",
		h.Location.Path, h.Location.Line, ev("job"), ev("agent"), ev("checkout_kind"), ev("checkout_path"),
		ev("checkout_refuses_fork"), ev("trigger"), ev("checkout_ref_expression"))
}

func detectCheckout(t *testing.T, workflow string) rules.DetectOutput {
	t.Helper()
	return dettest.Run(t, rules.GHAUntrustedCheckout{}, checkoutInput(t, workflow))
}

const wfPath = ".github/workflows/agent.yml"

// TestGHACheckoutCases: step order, checkout path against the agent's
// working directory, run-based checkouts, v7 behaviour and triggers
// (scan-engine §4.10 gha_untrusted_checkout; FR-1.22, SCN-602).
func TestGHACheckoutCases(t *testing.T) {
	t.Parallel()
	const head = `on: pull_request_target
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
`
	cases := []struct {
		name, workflow string
		want           []string
	}{
		{
			name: "head sha at the root before the agent",
			workflow: head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: review
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref=${{ github.event.pull_request.head.sha }}"},
		},
		{
			name: "head checked out into path pr, agent at the root",
			workflow: head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          path: pr
      - uses: anthropics/claude-code-action@v1
`,
		},
		{
			name: "head into path pr, agent working directory pr",
			workflow: head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
          path: ./pr/
      - run: claude -p "review"
        working-directory: pr
`,
			want: []string{wfPath + ":10 job=review agent=claude kind=actions_checkout path=pr refuses=false trigger=pull_request_target ref=${{ github.head_ref }}"},
		},
		{
			name: "head into path pr, default working directory pr",
			workflow: "defaults: {run: {working-directory: pr}}\n" + head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
          path: pr
      - run: claude -p "review"
`,
			want: []string{wfPath + ":11 job=review agent=claude kind=actions_checkout path=pr refuses=false trigger=pull_request_target ref=${{ github.head_ref }}"},
		},
		{
			name: "checkout after the agent step",
			workflow: head + `      - uses: anthropics/claude-code-action@v1
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`,
		},
		{
			name: "gh pr checkout in a run step before the agent",
			workflow: head + `      - uses: actions/checkout@v4
      - run: gh pr checkout ${{ github.event.pull_request.number }}
      - run: claude -p "review this"
`,
			want: []string{wfPath + ":8 job=review agent=claude kind=gh_pr_checkout path=null refuses=false trigger=pull_request_target ref=gh pr checkout ${{ github.event.pull_request.number }}"},
		},
		{
			name: "git fetch of pull head followed by git checkout",
			workflow: head + `      - run: |
          git fetch origin pull/${{ github.event.number }}/head:pr
          git checkout pr
      - uses: openai/codex-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=openai/codex-action@v1 kind=git_fetch_pull path=null refuses=false trigger=pull_request_target ref=git fetch origin pull/${{ github.event.number }}/head:pr"},
		},
		{
			name: "git fetch of pull head without a checkout",
			workflow: head + `      - run: git fetch origin pull/1/head
      - uses: openai/codex-action@v1
`,
		},
		{
			name: "checkout v7 without the unsafe flag refuses forks",
			workflow: head + `      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=true trigger=pull_request_target ref=${{ github.event.pull_request.head.ref }}"},
		},
		{
			name: "checkout pinned to a commit is not known to refuse forks",
			workflow: head + `      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v7.0.0
        with:
          ref: ${{ github.head_ref }}
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref=${{ github.head_ref }}"},
		},
		{
			name: "checkout at a branch is not known to refuse forks",
			workflow: head + `      - uses: actions/checkout@main
        with:
          ref: ${{ github.head_ref }}
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref=${{ github.head_ref }}"},
		},
		{
			name: "agent step that checks out the head before a later agent step",
			workflow: head + `      - run: |
          claude -p "triage"
          gh pr checkout 1
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=gh_pr_checkout path=null refuses=false trigger=pull_request_target ref=gh pr checkout 1"},
		},
		{
			name: "checkout v7 with the unsafe flag",
			workflow: head + `      - uses: actions/checkout@v7.1.0
        with:
          allow-unsafe-pr-checkout: true
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref="},
		},
		{
			name: "agent action at the root although it sets working-directory",
			workflow: head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@v1
        working-directory: pr
`,
			want: []string{wfPath + ":9 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref=${{ github.event.pull_request.head.sha }}"},
		},
		{
			name: "head ref on v7 with the unsafe flag as an expression",
			workflow: head + `      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: ${{ inputs.unsafe }}
      - uses: anthropics/claude-code-action@v1
`,
			want: []string{wfPath + ":10 job=review agent=anthropics/claude-code-action@v1 kind=actions_checkout path=null refuses=false trigger=pull_request_target ref=${{ github.event.pull_request.head.sha }}"},
		},
		{
			name: "checkout of the base ref",
			workflow: head + `      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
`,
		},
		{
			name: "pull_request trigger",
			workflow: strings.Replace(head, "pull_request_target", "pull_request", 1) + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@v1
`,
		},
		{
			name: "workflow_run head branch via repository and ref",
			workflow: `on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: ${{ github.event.workflow_run.head_repository.full_name }}
          ref: ${{ github.event.workflow_run.head_branch }}
      - uses: openai/codex-action@v1
`,
			want: []string{wfPath + ":13 job=fix agent=openai/codex-action@v1 kind=actions_checkout path=null refuses=false trigger=workflow_run ref=${{ github.event.workflow_run.head_branch }}"},
		},
		{
			name: "head checkout and agent in different jobs",
			workflow: `on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := detectCheckout(t, tc.workflow)
			var got []string
			for _, h := range out.Hits {
				got = append(got, hitView(h))
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// TestGHACheckoutLocalFiles: the jobs of a local reusable workflow have a
// workspace each, so a checkout in one does not reach an agent in another;
// within one of them, and through a local composite action, it does.
func TestGHACheckoutLocalFiles(t *testing.T) {
	t.Parallel()
	const (
		calls = `on: pull_request_target
jobs:
  call:
    uses: ./.github/workflows/review.yml
`
		fetch = `      - run: gh pr checkout 1
`
		agent = `      - uses: anthropics/claude-code-action@v1
`
	)
	hit := []string{"/jobs/call/steps/1"}
	cases := []struct {
		name, workflow, path, file string
		want                       []string
	}{
		{
			name: "reusable workflow with both steps in one job", workflow: calls, path: ".github/workflows/review.yml",
			file: "on: workflow_call\njobs:\n  review:\n    steps:\n" + fetch + agent, want: hit,
		},
		{
			name: "reusable workflow with the steps in two jobs", workflow: calls, path: ".github/workflows/review.yml",
			file: "on: workflow_call\njobs:\n  fetch:\n    steps:\n" + fetch + "  review:\n    steps:\n" + agent,
		},
		{
			name: "checkout in a local composite action", path: "fetch/action.yml",
			workflow: "on: pull_request_target\njobs:\n  call:\n    steps:\n      - uses: ./fetch\n" + agent,
			file:     "runs:\n  using: composite\n  steps:\n" + fetch, want: hit,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := checkoutInputFiles(t, tc.workflow, map[string]string{tc.path: tc.file})
			out := dettest.Run(t, rules.GHAUntrustedCheckout{}, in)
			var got []string
			for _, h := range out.Hits {
				got = append(got, h.Location.Pointer)
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("hit pointers (-want +got):\n%s", d)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// TestGHACheckoutAbsentTriggers: step nodes without workflow_triggers are
// not "no trigger"; a job with an agent step is not assessed, a job without
// one has nothing to assess.
func TestGHACheckoutAbsentTriggers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		last string
		want []rules.Unassessed
	}{
		"agent step":    {"uses: anthropics/claude-code-action@v1", []rules.Unassessed{{Path: wfPath, Reason: "rule_skipped"}}},
		"no agent step": {"run: make test", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := checkoutInput(t, "on: pull_request_target\njobs:\n  review:\n    steps:\n      - run: gh pr checkout 1\n      - "+tc.last+"\n")
			nodes, dropped := in.Nodes.Nodes(), 0
			for i, n := range nodes {
				if n.Kind != "step" {
					continue
				}
				nodes[i].Fields = slices.DeleteFunc(slices.Clone(n.Fields), func(m model.Member) bool { return m.Key == "workflow_triggers" })
				dropped += len(n.Fields) - len(nodes[i].Fields)
			}
			if dropped != 2 {
				t.Fatalf("dropped %d workflow_triggers fields, want 2", dropped)
			}
			in.Nodes = model.NewIndex(nodes...)
			out := dettest.Run(t, rules.GHAUntrustedCheckout{}, in)
			if len(out.Hits) != 0 {
				t.Errorf("hits = %d, want none", len(out.Hits))
			}
			if d := cmp.Diff(tc.want, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestGHACheckoutMalformedText: incomplete expressions, empty pull numbers
// and odd paths in the run text, ref, path and working directory are judged
// without a panic or an error and pass the determinism harness.
func TestGHACheckoutMalformedText(t *testing.T) {
	t.Parallel()
	q := func(s string) string { // a JSON string is a YAML double-quoted scalar
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, tc := range map[string]struct{ run, ref, path, dir string }{
		"plain":                 {"gh pr checkout 1", "${{ github.head_ref }}", "pr", "./pr/"},
		"expressions":           {"git fetch origin pull/${{ github.event.number }}/head:pr\ngit checkout pr", "refs/pull/1/merge", "${{ vars.DIR }}", "$GITHUB_WORKSPACE/.."},
		"incomplete expression": {"git fetch pull//head && claude -p x", "${{", "../~/a", "${{ github.workspace }}"},
		"empty":                 {"", "", "", ""},
		"unclosed quote":        {"gh pr checkout '", "}}${{", "/", "\\"},
		"control characters":    {"git fetch origin pull/1/head\x00\ngit checkout", "\t", "a\nb", "\u202e"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dettest.Run(t, rules.GHAUntrustedCheckout{}, checkoutInput(t, "on: pull_request_target\njobs:\n  review:\n    steps:\n"+
				"      - run: "+q(tc.run)+"\n        working-directory: "+q(tc.dir)+"\n"+
				"      - uses: actions/checkout@v7\n        with: {ref: "+q(tc.ref)+", path: "+q(tc.path)+"}\n"+
				"      - run: claude -p x\n        working-directory: "+q(tc.dir)+"\n"))
		})
	}
}

// TestGHACheckoutUnknown: a step that cannot be judged after a head
// checkout, or triggers that do not parse, are not assessed, never clean.
// The reason is the Unknown's own reason when it is one of scan-engine
// §4.5, else rule_skipped; never input_unparsed for a value that parsed.
func TestGHACheckoutUnknown(t *testing.T) {
	t.Parallel()
	const head = `on: pull_request_target
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
`
	cases := []struct{ name, workflow, reason string }{
		{"uses is an expression", head + `      - uses: ${{ vars.CHECKOUT }}
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"checkout path is an expression", head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
          path: ${{ vars.DIR }}
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"triggers do not parse", `on: [pull_request_target, {workflow_run: {}}]
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"checkout ref is a mapping", head + `      - uses: actions/checkout@v4
        with:
          ref: {sha: abc}
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"checkout repository is a list", head + `      - uses: actions/checkout@v4
        with:
          repository: [a, b]
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"unsafe flag is an expression", head + `      - uses: actions/checkout@v7
        with:
          allow-unsafe-pr-checkout: ${{ inputs.unsafe }}
      - uses: anthropics/claude-code-action@v1
`, "rule_skipped"},
		{"agent working directory is an expression", head + `      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
      - run: claude -p "review"
        working-directory: ${{ inputs.dir }}
`, "rule_skipped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := detectCheckout(t, tc.workflow)
			if len(out.Hits) != 0 {
				t.Errorf("hits = %d, want none", len(out.Hits))
			}
			want := []rules.Unassessed{{Path: wfPath, Reason: tc.reason}}
			if d := cmp.Diff(want, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestGHACheckoutUnknownWith: an Unknown with.ref, with.repository or
// allow-unsafe-pr-checkout of an actions/checkout step is not a judged
// "no checkout", and an Unknown with.path of a head checkout is not the
// workspace root; the later agent step is not assessed with the Unknown's
// reason.
func TestGHACheckoutUnknownWith(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"ref", "repository", "allow-unsafe-pr-checkout", "path"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			in := checkoutInput(t, `on: pull_request_target
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: anthropics/claude-code-action@v1
`)
			nodes := in.Nodes.Nodes()
			members := []model.Member{{Key: field, Value: model.NewUnknown("requires_permission", model.Loc{})}}
			if field == "path" {
				members = append(members, model.Member{Key: "ref", Value: model.NewString("refs/pull/1/merge", "", model.Loc{})})
			}
			unknown := model.NewMap(members, model.Loc{})
			replaced := false
			for i, n := range nodes {
				idx, _ := n.Root().Get("index")
				if i, _ := idx.Int(); n.Kind != "step" || i != 0 { // the checkout step
					continue
				}
				for j, m := range n.Fields {
					if m.Key == "with" {
						nodes[i].Fields = append(slices.Clone(n.Fields[:j]), append([]model.Member{{Key: "with", Value: unknown}}, n.Fields[j+1:]...)...)
						replaced = true
					}
				}
			}
			if !replaced {
				t.Fatal("no checkout step with a with field in the model")
			}
			in.Nodes = model.NewIndex(nodes...)
			out := dettest.Run(t, rules.GHAUntrustedCheckout{}, in)
			if len(out.Hits) != 0 {
				t.Errorf("hits = %d, want none", len(out.Hits))
			}
			want := []rules.Unassessed{{Path: wfPath, Reason: "requires_permission"}}
			if d := cmp.Diff(want, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestGHACheckoutAgentLists: the params agent_actions and agent_clis bound
// which agent steps count; an agent the rule's lists do not name is no
// agent step for this rule.
func TestGHACheckoutAgentLists(t *testing.T) {
	t.Parallel()
	in := checkoutInput(t, `on: pull_request_target
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: openai/codex-action@v1
      - run: codex exec "review"
      - uses: anthropics/claude-code-action@v1
      - run: claude -p "review"
`)
	in.Lists = rules.NewDataLists(map[string][]string{
		"gha_head_ref_contexts": rules.BuiltinListValues("gha_head_ref_contexts"),
		"gha_agent_actions":     {"anthropics/claude-code-action"},
		"gha_agent_clis":        {"claude -p", "claude --print"},
	})
	out := dettest.Run(t, rules.GHAUntrustedCheckout{}, in)
	var got []string
	for _, h := range out.Hits {
		got = append(got, h.Location.Pointer)
	}
	if d := cmp.Diff([]string{"/jobs/review/steps/3", "/jobs/review/steps/4"}, got); d != "" {
		t.Errorf("hit pointers (-want +got):\n%s", d)
	}
	if len(out.Unassessed) != 0 {
		t.Errorf("unassessed = %+v, want none", out.Unassessed)
	}
}

// TestSCN602IsTheWorkedExample proves that rules/SCN-602.yaml is the worked
// example of scan-engine §4.2 (testdata/examples/SCN-602.yaml, a copy of
// examples/scan/rules/SCN-602.yaml): every field equal, cases appended only.
func TestSCN602IsTheWorkedExample(t *testing.T) {
	t.Parallel()
	shipped, err := fs.ReadFile(builtin.Files, "SCN-602.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join("testdata", "examples", "SCN-602.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := rules.Parse(example)
	if err != nil {
		t.Fatal(err)
	}
	current, err := rules.Parse(shipped)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Tests) < len(original.Tests) {
		t.Fatal("shipped rule removed worked-example test cases")
	}
	current.Tests = current.Tests[:len(original.Tests)]
	if d := cmp.Diff(original, current); d != "" {
		t.Errorf("rules/SCN-602.yaml differs from the worked example (-example +shipped):\n%s", d)
	}
}

// TestGHACheckoutParams: CheckParams refuses unknown keys, a missing or
// empty trigger list and list names that do not exist.
func TestGHACheckoutParams(t *testing.T) {
	t.Parallel()
	d := rules.GHAUntrustedCheckout{}
	if err := d.CheckParams(checkoutParams(), checkoutLists()); err != nil {
		t.Fatalf("CheckParams(SCN-602 params) = %v, want nil", err)
	}
	bad := map[string]func(map[string]any){
		"unknown key":     func(p map[string]any) { p["extra"] = 1 },
		"no triggers":     func(p map[string]any) { delete(p, "triggers") },
		"empty triggers":  func(p map[string]any) { p["triggers"] = []any{} },
		"trigger no text": func(p map[string]any) { p["triggers"] = []any{1} },
		"unknown list":    func(p map[string]any) { p["head_ref_contexts"] = "no_such_list" },
		"list not text":   func(p map[string]any) { p["agent_clis"] = 3 },
	}
	for name, mutate := range bad {
		p := checkoutParams()
		mutate(p)
		if err := d.CheckParams(p, checkoutLists()); err == nil {
			t.Errorf("%s: CheckParams accepted %v", name, p)
		}
	}
	if d.Name() != "gha_untrusted_checkout" || d.Version() < 1 || len(d.Kinds()) == 0 {
		t.Errorf("Name, Version, Kinds = %q, %d, %v", d.Name(), d.Version(), d.Kinds())
	}
}

// TestGHACheckoutDeterminism runs the determinism harness over a workflow
// with several jobs and hits (scan-engine §4.8).
func TestGHACheckoutDeterminism(t *testing.T) {
	t.Parallel()
	in := checkoutInput(t, `on: [pull_request_target, workflow_run]
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr checkout 1
      - run: claude -p x
      - uses: anthropics/claude-code-action@v1
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: refs/pull/1/merge
      - uses: openai/codex-action@v1
`)
	if err := dettest.Check(t.Context(), rules.GHAUntrustedCheckout{}, in); err != nil {
		t.Fatal(err)
	}
	out := dettest.Run(t, rules.GHAUntrustedCheckout{}, in)
	if len(out.Hits) != 3 {
		t.Errorf("hits = %d, want 3", len(out.Hits))
	}
}
