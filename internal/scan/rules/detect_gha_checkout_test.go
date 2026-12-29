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

// TestGHACheckoutRunText: a run step is read command by command: the
// directory of cd, git -C and a subshell, a fetch in one step and its
// checkout in a later one, and the directory in which the agent is started.
// A directory or a ref that cannot be read is not assessed.
func TestGHACheckoutRunText(t *testing.T) {
	t.Parallel()
	const (
		skipped = "rule_skipped"
		base    = "uses: actions/checkout@v4"
		basePR  = "{uses: actions/checkout@v4, with: {path: pr}}"
		action  = "uses: anthropics/claude-code-action@v1"
		claude  = "run: claude -p review"
		inPR    = "{run: claude -p review, working-directory: pr}"
		fetch   = "run: git fetch origin pull/1/head"
	)
	run := func(lines ...string) string {
		return "run: |\n          " + strings.Join(lines, "\n          ")
	}
	cases := []struct {
		name   string
		steps  []string
		want   []string // "<agent step> <checkout step> <checkout_path>"
		reason string
	}{
		{"cd into a second repository", []string{base, basePR, run("cd pr", "gh pr checkout 1"), claude}, nil, ""},
		{"cd into a second repository, agent there", []string{base, basePR, run("cd pr && gh pr checkout 1"), inPR}, []string{"3 2 pr"}, ""},
		{"cd into a directory of the repository", []string{base, run("cd docs", "gh pr checkout 1"), action}, []string{"2 1 null"}, ""},
		{"working directory inside the repository", []string{base, "{run: gh pr checkout 1, working-directory: docs}", action}, []string{"2 1 null"}, ""},
		{"cd back with ..", []string{run("cd pr", "cd ..", "gh pr checkout 1"), claude}, []string{"1 0 null"}, ""},
		{"cd in a subshell", []string{base, basePR, run("(cd pr && make)", "gh pr checkout 1"), claude}, []string{"3 2 null"}, ""},
		{"pushd and popd", []string{run("pushd pr", "make", "popd", "gh pr checkout 1"), claude}, []string{"1 0 null"}, ""},
		{"cd to the workspace", []string{run(`cd "$GITHUB_WORKSPACE/pr"`, `cd ${{ github.workspace }}`, "gh pr checkout 1"), claude}, []string{"1 0 null"}, ""},
		{"cd to a variable", []string{run(`cd "$DIR"`, "gh pr checkout 1"), claude}, nil, skipped},
		{"cd in a child shell", []string{base, basePR, run(`bash -c "cd pr && gh pr checkout 1"`), claude}, nil, ""},
		{"checkout in a child shell", []string{run(`bash -c "gh pr checkout 1"`), claude}, []string{"1 0 null"}, ""},
		{"git -C fetch and checkout", []string{base, basePR, run("git -C pr fetch origin pull/1/head", "git -C pr checkout FETCH_HEAD"), claude}, nil, ""},
		{"git -C fetch and checkout, agent there", []string{base, basePR, run("git -C pr fetch origin pull/1/head", "git -C pr checkout FETCH_HEAD"), inPR}, []string{"3 2 pr"}, ""},
		{"git -C the workspace", []string{run(`git -C "${{ github.workspace }}" fetch origin pull/1/head`, "git checkout FETCH_HEAD"), claude}, []string{"1 0 null"}, ""},
		{"git -C a variable", []string{run(`git -C "$DIR" fetch origin pull/1/head`, `git -C "$DIR" checkout FETCH_HEAD`), claude}, nil, skipped},
		{"git options before the command", []string{run("git -c protocol.version=2 fetch origin pull/1/head", "git --no-pager checkout FETCH_HEAD"), claude}, []string{"1 0 null"}, ""},
		{"fetch and checkout of two repositories", []string{base, basePR, run("git -C pr fetch origin pull/1/head", "git checkout main"), claude}, nil, ""},
		{"clone, then checkout in the clone", []string{base, run("git clone https://example.com/acme/app.git pr", "cd pr", "gh pr checkout 1"), claude}, nil, ""},
		{"fetch with an operator in its expression", []string{run("git fetch origin pull/${{ inputs.pr || github.event.number }}/head", "git checkout FETCH_HEAD"), claude}, []string{"1 0 null"}, ""},
		{"fetch over two lines", []string{run("git fetch origin \\", "  pull/1/head", "git checkout FETCH_HEAD"), claude}, []string{"1 0 null"}, ""},
		{"commands in a comment", []string{run("# don't gh pr checkout 1", "make"), claude}, nil, ""},
		{"command after a comment with a quote", []string{run("# don't trust it", "gh pr checkout 1"), claude}, []string{"1 0 null"}, ""},
		{"fetch and checkout of FETCH_HEAD in two steps", []string{fetch, "run: git checkout FETCH_HEAD", claude}, []string{"2 1 null"}, ""},
		{"fetch and checkout of its branch in two steps", []string{fetch + ":pr-1", "run: git switch pr-1", claude}, []string{"2 1 null"}, ""},
		{"fetch and checkout of its remote branch in two steps", []string{fetch + ":refs/remotes/origin/pr", "run: git checkout origin/pr", claude}, []string{"2 1 null"}, ""},
		{"fetch and checkout of another branch in two steps", []string{fetch + ":pr-1", "run: git checkout main", claude}, nil, ""},
		{"fetch and checkout of a variable in two steps", []string{fetch + ":pr-1", `run: git checkout "$REF"`, claude}, nil, skipped},
		{"unread fetch of another branch after a fetch", []string{fetch + ":pr-1", run(`cd "$DIR"`, "git fetch origin pull/2/head:pr-2"), "run: git switch pr-1", claude}, []string{"3 2 null"}, ""},
		{"agent after cd into the checkout", []string{base, "{uses: actions/checkout@v4, with: {ref: refs/pull/1/merge, path: pr}}", run("cd pr", "claude -p review")}, []string{"2 1 pr"}, ""},
		{"agent output after cd into the checkout", []string{"{uses: actions/checkout@v4, with: {ref: refs/pull/1/merge, path: pr}}", run("cd pr", `out="$(claude -p review)"`)}, []string{"1 0 pr"}, ""},
		{"agent after cd out of the checkout", []string{"run: gh pr checkout 1", basePR, run("cd pr", "claude -p review")}, nil, ""},
		{"agent after cd to a variable", []string{"run: gh pr checkout 1", run(`cd "$DIR"`, "claude -p review")}, nil, skipped},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := detectCheckout(t, "on: pull_request_target\njobs:\n  review:\n    steps:\n      - "+strings.Join(tc.steps, "\n      - ")+"\n")
			var got []string
			for _, h := range out.Hits {
				step := func(l rules.Location) string { return l.Pointer[strings.LastIndex(l.Pointer, "/")+1:] }
				dir := "null"
				if s, ok := h.Evidence["checkout_path"].Str(); ok {
					dir = s
				}
				got = append(got, step(h.Location)+" "+step(h.Related[0])+" "+dir)
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			var want []rules.Unassessed
			if tc.reason != "" {
				want = []rules.Unassessed{{Path: wfPath, Reason: tc.reason}}
			}
			if d := cmp.Diff(want, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestGHACheckoutDirectories: with.path and working-directory are read
// relative to the workspace in every spelling of the workspace context. A
// directory that cannot be placed in the workspace (absolute, above it, a
// longer variable name) is not assessed, never another directory.
func TestGHACheckoutDirectories(t *testing.T) {
	t.Parallel()
	const skipped = "rule_skipped"
	for _, tc := range []struct{ name, path, dir, want, reason string }{
		{name: "workspace context in path", path: "${{ github.workspace }}/pr", dir: "pr", want: "pr"},
		{name: "workspace context in path, agent at the root", path: "${{ github.workspace }}/pr", dir: "."},
		{name: "workspace context is the path", path: "${{ github.workspace }}", dir: "", want: "null"},
		{name: "index syntax", path: "pr", dir: "${{ github['workspace'] }}/pr", want: "pr"},
		{name: "other letter case", path: ".", dir: "${{ GitHub.Workspace }}", want: "null"},
		{name: "backslashes", path: "pr/app", dir: `.\pr\app`, want: "pr/app"},
		{name: "absolute working directory", path: ".", dir: "/home/runner/work/app/app", reason: skipped},
		{name: "file-system root", path: ".", dir: "/", reason: skipped},
		{name: "drive letter", path: ".", dir: `D:\a\app\app`, reason: skipped},
		{name: "above the workspace", path: ".", dir: "../app", reason: skipped},
		{name: "text after the context", path: ".", dir: "${{ github.workspace }}-old", reason: skipped},
		{name: "longer variable name", path: ".", dir: "$GITHUB_WORKSPACE_OLD", reason: skipped},
		{name: "parent of the workspace", path: ".", dir: "${{ runner.workspace }}/app", reason: skipped},
		{name: "absolute path", path: "/home/runner/work/app/app", dir: ".", reason: skipped},
		{name: "path above the workspace", path: "../app", dir: ".", reason: skipped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkDirectory(t, `on: pull_request_target
jobs:
  review:
    steps:
      - uses: actions/checkout@v4
        with: {ref: refs/pull/1/merge, path: "`+strings.ReplaceAll(tc.path, `\`, `\\`)+`"}
      - run: claude -p review
        working-directory: "`+strings.ReplaceAll(tc.dir, `\`, `\\`)+`"
`, tc.want, tc.reason)
		})
	}
	for _, tc := range []struct{ name, cd, want, reason string }{
		{name: "cd, index syntax", cd: `cd "${{ github['workspace'] }}"`, want: "null"},
		{name: "cd, PowerShell variable", cd: `cd $env:GITHUB_WORKSPACE`, want: "null"},
		{name: "cd, cmd variable", cd: `cd %GITHUB_WORKSPACE%/docs/..`, want: "null"},
		{name: "cd, longer variable name", cd: `cd "$GITHUB_WORKSPACE_OLD"`, reason: skipped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkDirectory(t, "on: pull_request_target\njobs:\n  review:\n    steps:\n      - run: |\n          "+
				tc.cd+"\n          gh pr checkout 1\n      - run: claude -p review\n", tc.want, tc.reason)
		})
	}
}

// checkDirectory compares the checkout_path of the only hit ("" for no hit)
// and the reason of the only unassessed record ("" for none).
func checkDirectory(t *testing.T, workflow, want, reason string) {
	t.Helper()
	out := detectCheckout(t, workflow)
	var got, wantHits []string
	for _, h := range out.Hits {
		dir := "null"
		if s, ok := h.Evidence["checkout_path"].Str(); ok {
			dir = s
		}
		got = append(got, dir)
	}
	if want != "" {
		wantHits = []string{want}
	}
	if d := cmp.Diff(wantHits, got); d != "" {
		t.Errorf("checkout_path of the hits (-want +got):\n%s", d)
	}
	var wantNA []rules.Unassessed
	if reason != "" {
		wantNA = []rules.Unassessed{{Path: wfPath, Reason: reason}}
	}
	if d := cmp.Diff(wantNA, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
		t.Errorf("unassessed (-want +got):\n%s", d)
	}
}

// TestGHACheckoutPlanSubjects: a hit of the plan carries the agent step it is
// about, also when the unit's nodes are not in file order, other kinds stand
// between the steps and the hits are in another order than the nodes.
func TestGHACheckoutPlanSubjects(t *testing.T) {
	t.Parallel()
	data, err := fs.ReadFile(builtin.Files, "SCN-602.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := rules.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	unit := rules.Unit{ID: "local/acme-app"}
	for _, file := range []string{"c.yml", "a.yml", "b.yml"} {
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: unit.ID}, parse.FileInput{
			Path: ".github/workflows/" + file, Client: "github-actions", Parsed: true, Format: "yaml",
			Data: []byte("on: pull_request_target\njobs:\n  review:\n    steps:\n      - run: gh pr checkout 1\n      - run: make\n      - run: claude -p " + file + "\n"),
		}, parse.StepInput{})
		unit.Nodes = append(unit.Nodes, model.Node{Kind: "file", Unit: unit.ID, File: file})
		unit.Nodes = append(unit.Nodes, p.Nodes...)
	}
	unit.UserNodes = model.NewIndex(model.Node{Kind: "mcp_server", Unit: "user", File: "~/.claude.json"})
	res := plan.Evaluate(unit, rules.Env{})
	var got []string
	for _, h := range res.Hits {
		run, _ := h.Node.Root().Get("run")
		text, _ := run.Str()
		got = append(got, h.Detector.Location.Path+" "+h.Node.File+" "+text)
		if n := unit.Nodes[h.Index]; n.Kind != "step" || n.File != h.Node.File {
			t.Errorf("index %d is the %s node of %s, the hit is on %s", h.Index, n.Kind, n.File, h.Node.File)
		}
	}
	var want []string
	for _, file := range []string{"a.yml", "b.yml", "c.yml"} {
		want = append(want, ".github/workflows/"+file+" .github/workflows/"+file+" claude -p "+file)
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("location, node file and run text of the hits (-want +got):\n%s", d)
	}
	if len(res.NotAssessed) != 0 {
		t.Errorf("not assessed = %+v, want none", res.NotAssessed)
	}
}

// TestGHACheckoutUnknownCaller: the triggers of a workflow that starts on
// workflow_call are those of its caller. Without a caller in the unit, a job
// that would be a hit is not assessed; a caller in the unit is judged with
// its own triggers.
func TestGHACheckoutUnknownCaller(t *testing.T) {
	t.Parallel()
	const (
		called = ".github/workflows/called.yml"
		steps  = "\njobs:\n  review:\n    steps:\n      - run: gh pr checkout 1\n      - uses: anthropics/claude-code-action@v1\n"
		calls  = "\njobs:\n  call:\n    uses: ./" + called + "\n"
	)
	notAssessed := []rules.Unassessed{{Path: called, Reason: "rule_skipped"}}
	for name, tc := range map[string]struct {
		called, caller string
		hits           int
		want           []rules.Unassessed
	}{
		"no caller":                        {called: "on: workflow_call" + steps, want: notAssessed},
		"no caller, other trigger":         {called: "on: [push, workflow_call]" + steps, want: notAssessed},
		"no caller, own trigger":           {called: "on: [pull_request_target, workflow_call]" + steps, hits: 1},
		"no caller, nothing to assess":     {called: "on: workflow_call\njobs:\n  review:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"},
		"caller with a trusted trigger":    {called: "on: workflow_call" + steps, caller: "on: push" + calls},
		"caller with an untrusted trigger": {called: "on: workflow_call" + steps, caller: "on: pull_request_target" + calls, hits: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var nodes []model.Node
			for _, f := range [][2]string{{called, tc.called}, {wfPath, tc.caller}} {
				if f[1] == "" {
					continue
				}
				p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
					Path: f[0], Client: "github-actions", Parsed: true, Format: "yaml", Data: []byte(f[1]),
				}, parse.StepInput{ReadFile: func(string, int64) ([]byte, error) { return []byte(tc.called), nil }})
				nodes = append(nodes, p.Nodes...)
			}
			out := dettest.Run(t, rules.GHAUntrustedCheckout{}, rules.DetectInput{
				Unit: "local/acme-app", Nodes: model.NewIndex(nodes...), Params: checkoutParams(), Lists: checkoutLists(),
			})
			if len(out.Hits) != tc.hits {
				t.Errorf("hits = %d, want %d", len(out.Hits), tc.hits)
			}
			if d := cmp.Diff(tc.want, out.Unassessed, cmpopts.IgnoreFields(rules.Unassessed{}, "Detail")); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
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

// TestBuiltinListsShared: every call returns the same lists, and a caller
// that changes what Get returned does not change them for the next one.
func TestBuiltinListsShared(t *testing.T) { // not parallel: AllocsPerRun
	const name = "gha_head_ref_contexts"
	items, ok := rules.BuiltinLists().Get(name)
	if !ok || len(items) == 0 {
		t.Fatalf("Get(%s) = %v, %t", name, items, ok)
	}
	items[0] = "changed"
	again, _ := rules.BuiltinLists().Get(name)
	if d := cmp.Diff(rules.BuiltinListValues(name), again); d != "" {
		t.Errorf("list after a caller changed its copy (-want +got):\n%s", d)
	}
	if n := testing.AllocsPerRun(10, func() { rules.BuiltinLists() }); n != 0 {
		t.Errorf("BuiltinLists allocates %v times per call, want 0", n)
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
