// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse/cicircleci"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

const ccPath = ".circleci/config.yml"

// ccHead is the part of a CircleCI file before the steps of the job
// review: its first step (checkout) is on line 16, the steps of a case
// start on line 17.
const ccHead = `version: 2.1
parameters:
  pr-ref:
    type: string
    default: ""
workflows:
  ai:
    jobs:
      - review:
          context: acme-ai
jobs:
  review:
    docker:
      - image: cimg/node:20.11.1
    steps:
      - checkout
`

// circleInput models one .circleci/config.yml with the CircleCI parser and
// the params of rules/SCN-652.yaml.
func circleInput(t *testing.T, file string) rules.DetectInput {
	t.Helper()
	p := cicircleci.Parse(t.Context(), cicircleci.Input{Unit: "local/acme-app", Path: ccPath, Data: []byte(file)})
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: "SCN-652", Version: 1}, Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"},
		Lists:  rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")}),
	}
}

// circleView is the part of a hit the tests compare.
func circleView(h rules.DetectHit) string {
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
	related := 0
	if len(h.Related) > 0 {
		related = h.Related[0].Line
	}
	return fmt.Sprintf("%s:%d fetch@%d workflow=%s job=%s agent=%s source=%s dir=%s cmd=%s ref=%s",
		h.Location.Path, h.Location.Line, related, ev("workflow"), ev("job"), ev("agent"), ev("ref_source"),
		ev("checkout_dir"), ev("fetch_command"), ev("ref_expression"))
}

// TestCircleCIFetchCases: where the ref of a git command comes from (a
// pipeline parameter, the webhook body, the pull-request API), the order of
// fetch and agent within one job, each step's own shell, and the agent's
// directory (scan-rules-catalogue SCN-652; FR-2.20).
func TestCircleCIFetchCases(t *testing.T) {
	t.Parallel()
	const prParam = "<< pipeline.parameters.pr-ref >>"
	cases := []struct {
		name, file string
		want       []string
		unassessed []rules.Unassessed
	}{
		{
			name: "pipeline parameter fetched in one step, agent in the next",
			file: ccHead + `      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
      - run: claude -p "review the change"
`,
			want: []string{ccPath + ":18 fetch@17 workflow=ai job=review agent=claude source=pipeline_parameter dir=null cmd=git fetch origin " + prParam + " ref=" + prParam},
		},
		{
			name: "pipeline parameter pulled before the agent",
			file: ccHead + `      - run: git pull origin << pipeline.parameters.pr-ref >>
      - run: claude -p "review"
`,
			want: []string{ccPath + ":18 fetch@17 workflow=ai job=review agent=claude source=pipeline_parameter dir=null cmd=git pull origin " + prParam + " ref=" + prParam},
		},
		{
			name: "webhook body read into a variable in one multi-line step",
			file: ccHead + `      - run:
          name: Fetch and review
          command: |
            REF=$(echo '<< pipeline.trigger_parameters.webhook.body >>' | jq -r .ref)
            git fetch origin "$REF"
            git checkout FETCH_HEAD
            codex exec "review"
`,
			want: []string{ccPath + ":17 fetch@17 workflow=ai job=review agent=codex source=webhook_body dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "pull-request API ref inline in the checkout",
			file: ccHead + `      - run: git checkout "$(curl -s https://github.example.com/api/v3/repos/acme/app/pulls/7 | jq -r .head.sha)"
      - run: claude --print "review"
`,
			want: []string{ccPath + ":18 fetch@17 workflow=ai job=review agent=claude source=pr_api dir=null cmd=git checkout \"$(curl -s https://github.example.com/api/v3/repos/acme/app/pulls/7 | jq -r .head.sha)\" ref=$(curl -s https://github.example.com/api/v3/repos/acme/app/pulls/7 | jq -r .head.sha)"},
		},
		{
			name: "clone into a directory that a later step starts the agent in",
			file: ccHead + `      - run: git clone --branch << pipeline.parameters.pr-ref >> https://github.example.com/acme/app.git work
      - run: cd work && claude -p "review"
`,
			want: []string{ccPath + ":18 fetch@17 workflow=ai job=review agent=claude source=pipeline_parameter dir=null cmd=git clone --branch " + prParam + " https://github.example.com/acme/app.git work ref=" + prParam},
		},
		{
			name: "step environment variable from a pipeline parameter",
			file: ccHead + `      - run:
          environment:
            REF: << pipeline.parameters.pr-ref >>
          command: git fetch origin "$REF" && git checkout FETCH_HEAD && claude -p "review"
`,
			want: []string{ccPath + ":17 fetch@17 workflow=ai job=review agent=claude source=pipeline_parameter dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "job environment variable from a pipeline parameter",
			file: `version: 2.1
workflows:
  ai:
    jobs: [review]
jobs:
  review:
    docker:
      - image: cimg/node:20.11.1
    environment:
      PR_REF: << pipeline.parameters.pr-ref >>
    steps:
      - run: git fetch origin "${PR_REF}"
      - run: git checkout FETCH_HEAD
      - run: claude -p "review"
`,
			want: []string{ccPath + ":14 fetch@12 workflow=ai job=review agent=claude source=pipeline_parameter dir=null cmd=git fetch origin \"${PR_REF}\" ref=${PR_REF}"},
		},
		{
			name: "the parameter's branch cloned into a separate directory",
			file: ccHead + `      - run: git clone --branch << pipeline.parameters.pr-ref >> https://github.example.com/acme/app.git pr-src
      - run: claude -p "review the files in pr-src as data"
`,
		},
		{
			name: "the agent runs in the checkout that CircleCI makes",
			file: ccHead + `      - run: claude -p "review the branch << pipeline.git.branch >>"
`,
		},
		{
			name: "fetch after the agent",
			file: ccHead + `      - run: claude -p "review"
      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
`,
		},
		{
			name: "a branch of the pipeline is not untrusted",
			file: ccHead + `      - run: git fetch origin << pipeline.git.branch >> && git checkout FETCH_HEAD
      - run: claude -p "review"
`,
		},
		{
			name: "fetch and agent in different jobs",
			file: `version: 2.1
workflows:
  ai:
    jobs: [fetch, review]
jobs:
  fetch:
    docker:
      - image: cimg/node:20.11.1
    steps:
      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
  review:
    docker:
      - image: cimg/node:20.11.1
    steps:
      - checkout
      - run: claude -p "review"
`,
		},
		{
			name: "a variable of an earlier step is gone in the next shell",
			file: ccHead + `      - run: REF=<< pipeline.parameters.pr-ref >>
      - run: git fetch origin "$REF" && git checkout FETCH_HEAD
      - run: claude -p "review"
`,
		},
		{
			name: "the directory after the fetch cannot be judged",
			file: ccHead + `      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
      - run: cd "$WORK_DIR" && claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: ccPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "a job or command parameter in the fetch cannot be judged",
			file: `version: 2.1
commands:
  fetch-ref:
    parameters:
      ref:
        type: string
    steps:
      - run: git fetch origin << parameters.ref >> && git checkout FETCH_HEAD
workflows:
  ai:
    jobs: [review]
jobs:
  review:
    docker:
      - image: cimg/node:20.11.1
    steps:
      - fetch-ref:
          ref: main
      - run: claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: ccPath, Reason: "rule_skipped", Detail: "a git command with a job or command parameter cannot be judged"}},
		},
		{
			name: "an orb command after an untrusted fetch may run an agent",
			file: `version: 2.1
orbs:
  review: acme/review@1.2.3
workflows:
  ai:
    jobs: [review]
jobs:
  review:
    docker:
      - image: cimg/node:20.11.1
    steps:
      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
      - review/run
`,
			unassessed: []rules.Unassessed{{Path: ccPath, Reason: "rule_skipped", Detail: "an orb or unresolved step after an untrusted fetch may run an agent"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.CircleCIUntrustedFetch{}, circleInput(t, tc.file))
			var got []string
			for _, h := range out.Hits {
				got = append(got, circleView(h))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCircleCIFetchOtherPlatforms: the detector reads only the nodes of the
// CircleCI parser; a Bitbucket Pipelines file with the same fetch gives
// nothing.
func TestCircleCIFetchOtherPlatforms(t *testing.T) {
	t.Parallel()
	in := fetchInput(t, `pipelines:
  custom:
    ai-review:
      - variables:
          - name: BRANCH
      - step:
          script:
            - git fetch origin "$BRANCH"
            - claude -p "review"
`)
	out := dettest.Run(t, rules.CircleCIUntrustedFetch{}, in)
	if len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Errorf("got %v and %v, want nothing", out.Hits, out.Unassessed)
	}
}

// TestCircleCIFetchEvidenceKeys: a hit carries exactly the evidence fields
// of the catalogue entry of SCN-652 (file, workflow, job, fetch_command,
// ref_expression, ref_source, checkout_dir, agent, contexts,
// project_variables, webhook_sender), with the facts that are not in the
// file reported as not assessed, and the location of the agent's step.
func TestCircleCIFetchEvidenceKeys(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.CircleCIUntrustedFetch{}, circleInput(t, ccHead+`      - run: git fetch origin << pipeline.parameters.pr-ref >> && git checkout FETCH_HEAD
      - run:
          name: Review
          command: claude -p "review"
`))
	if len(out.Hits) != 1 {
		t.Fatalf("got %d hits, want 1", len(out.Hits))
	}
	h := out.Hits[0]
	var keys []string
	for k := range h.Evidence {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{
		"agent", "checkout_dir", "contexts", "fetch_command", "file", "job", "project_variables",
		"ref_expression", "ref_source", "webhook_sender", "workflow",
	}
	if diff := cmp.Diff(want, keys); diff != "" {
		t.Errorf("evidence keys (-want +got):\n%s", diff)
	}
	for _, k := range []string{"project_variables", "webhook_sender"} {
		if s, _ := h.Evidence[k].Str(); s != "not_assessed" {
			t.Errorf("%s = %v, want not_assessed", k, h.Evidence[k])
		}
	}
	var contexts []string
	for _, v := range h.Evidence["contexts"].Items() {
		s, _ := v.Str()
		contexts = append(contexts, s)
	}
	if diff := cmp.Diff([]string{"acme-ai"}, contexts); diff != "" {
		t.Errorf("contexts (-want +got):\n%s", diff)
	}
	if h.Location.Path != ccPath || h.Location.Line != 18 {
		t.Errorf("location = %+v, want the agent's step %s:18", h.Location, ccPath)
	}
}

// TestCircleCIFetchParams: the params name a data list that exists; any
// other key is refused.
func TestCircleCIFetchParams(t *testing.T) {
	t.Parallel()
	lists := rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")})
	d := rules.CircleCIUntrustedFetch{}
	if err := d.CheckParams(map[string]any{"agent_clis": "gha_agent_clis"}, lists); err != nil {
		t.Errorf("valid params refused: %v", err)
	}
	for _, p := range []map[string]any{
		{},
		{"agent_clis": "no_such_list"},
		{"agent_clis": "gha_agent_clis", "extra": true},
	} {
		if err := d.CheckParams(p, lists); err == nil {
			t.Errorf("params %v accepted", p)
		}
	}
}

// TestCircleCIFetchPersistentState keeps unmodelled shell and workspace state
// from being treated as an assessed agent invocation.
func TestCircleCIFetchPersistentState(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, steps, detail string
	}{
		{
			name: "bash environment",
			steps: `      - run: echo 'export REF=<< pipeline.parameters.pr-ref >>' >> "$BASH_ENV"
      - run: git fetch origin "$REF" && git checkout FETCH_HEAD
`,
			detail: "shell state loaded through BASH_ENV cannot be judged",
		},
		{
			name: "braced bash environment",
			steps: `      - run: echo 'export REF=<< pipeline.parameters.pr-ref >>' >> "${BASH_ENV}"
      - run: git fetch origin "$REF" && git checkout FETCH_HEAD
`,
			detail: "shell state loaded through BASH_ENV cannot be judged",
		},
		{
			name: "attached workspace",
			steps: `      - attach_workspace:
          at: .
`,
			detail: "files from an attached workspace cannot be judged",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, agent := range []bool{false, true} {
				file := ccHead + tc.steps
				var want []rules.Unassessed
				if agent {
					file += "      - run: claude -p review\n"
					want = []rules.Unassessed{{Path: ccPath, Reason: "rule_skipped", Detail: tc.detail}}
				}
				out := dettest.Run(t, rules.CircleCIUntrustedFetch{}, circleInput(t, file))
				if len(out.Hits) != 0 {
					t.Errorf("agent=%v: unexpected hits: %v", agent, out.Hits)
				}
				if diff := cmp.Diff(want, out.Unassessed); diff != "" {
					t.Errorf("agent=%v: unassessed (-want +got):\n%s", agent, diff)
				}
			}
		})
	}
}
