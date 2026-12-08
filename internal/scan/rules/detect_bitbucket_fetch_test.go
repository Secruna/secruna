// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse/cibitbucket"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

const bbPath = "bitbucket-pipelines.yml"

// fetchInput models one bitbucket-pipelines.yml with the Bitbucket parser
// and the params of rules/SCN-642.yaml.
func fetchInput(t *testing.T, file string) rules.DetectInput {
	t.Helper()
	p := cibitbucket.Parse(t.Context(), cibitbucket.Input{Unit: "local/acme-app", Path: bbPath, Data: []byte(file)})
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: "SCN-642", Version: 1}, Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"},
		Lists:  rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")}),
	}
}

// fetchView is the part of a hit the tests compare.
func fetchView(h rules.DetectHit) string {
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
	return fmt.Sprintf("%s:%d fetch@%d pipeline=%s step=%s agent=%s source=%s dir=%s cmd=%s ref=%s",
		h.Location.Path, h.Location.Line, related, ev("pipeline"), ev("step"), ev("agent"), ev("ref_source"),
		ev("checkout_dir"), ev("fetch_command"), ev("ref_expression"))
}

// TestBitbucketFetchCases: where the ref of a git command comes from (a
// custom-pipeline variable or the pull-request API), the order of fetch and
// agent within one step, and the agent's directory (scan-rules-catalogue
// SCN-642; FR-2.20).
func TestBitbucketFetchCases(t *testing.T) {
	t.Parallel()
	const custom = `pipelines:
  custom:
    ai-review:
      - variables:
          - name: BRANCH
      - step:
          name: review
          script:
`
	const push = `pipelines:
  branches:
    main:
      - step:
          name: review
          script:
`
	cases := []struct {
		name, file string
		want       []string
		unassessed []rules.Unassessed
	}{
		{
			name: "custom variable fetched and checked out before the agent",
			file: custom + `            - git fetch origin "$BRANCH"
            - git checkout FETCH_HEAD
            - claude -p "review the change"
`,
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "pull-request API ref through a shell variable",
			file: push + `            - PR_REF=$(curl -s "https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/$PR_ID" | jq -r .source.branch.name)
            - git fetch origin "$PR_REF"
            - git checkout "$PR_REF"
            - codex exec "review"
`,
			want: []string{bbPath + ":10 fetch@8 pipeline=branches/main step=review agent=codex source=pr_api dir=null cmd=git fetch origin \"$PR_REF\" ref=$PR_REF"},
		},
		{
			name: "pull-request API ref inline in the checkout",
			file: push + `            - git checkout $(curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.commit.hash)
            - claude --print "review"
`,
			want: []string{bbPath + ":8 fetch@7 pipeline=branches/main step=review agent=claude source=pr_api dir=null cmd=git checkout $(curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.commit.hash) ref=$(curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.commit.hash)"},
		},
		{
			name: "clone into a directory the agent is started in",
			file: custom + `            - git clone --branch "${BRANCH}" https://bitbucket.example.com/acme/app.git work
            - cd work
            - claude -p "review"
`,
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=work cmd=git clone --branch \"${BRANCH}\" https://bitbucket.example.com/acme/app.git work ref=${BRANCH}"},
		},
		{
			name: "agent in after-script after a fetch in script",
			file: custom + `            - git fetch origin "$BRANCH" && git reset --hard FETCH_HEAD
          after-script:
            - claude -p "summarise"
`,
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "clone into a separate directory, agent at the clone root",
			file: custom + `            - git clone --branch "$BRANCH" https://bitbucket.example.com/acme/app.git pr-src
            - claude -p "review the files in pr-src"
`,
		},
		{
			name: "agent before the fetch",
			file: custom + `            - claude -p "review"
            - git fetch origin "$BRANCH"
            - git checkout FETCH_HEAD
`,
		},
		{
			name: "literal ref and a built-in variable",
			file: push + `            - git fetch origin main
            - git checkout "$BITBUCKET_BRANCH"
            - claude -p "review"
`,
		},
		{
			name: "fetch and agent in different steps",
			file: custom + `            - git fetch origin "$BRANCH"
            - git checkout FETCH_HEAD
      - step:
          name: agent
          script:
            - claude -p "review"
`,
		},
		{
			name: "variable without the agent's marker is no agent call",
			file: custom + `            - git checkout "$BRANCH"
            - claude --version
`,
		},
		{
			name: "directory unknown after the fetch",
			file: custom + `            - git fetch origin "$BRANCH" && git checkout FETCH_HEAD
            - cd "$WORKDIR"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "pipe after the fetch may run an agent",
			file: custom + `            - git fetch origin "$BRANCH" && git checkout FETCH_HEAD
            - pipe: acme/review-pipe:1.0.0
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a pipe after an untrusted fetch may run an agent"}},
		},
		{
			name: "unparsed script line before the agent",
			file: custom + `            - git fetch origin "$BRANCH"
            - {weird: value}
            - claude -p "review"
`,
			want:       []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
			unassessed: nil,
		},
		{
			name: "unparsed script line, no fetch seen",
			file: custom + `            - {weird: value}
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line before the agent cannot be judged"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, fetchInput(t, tc.file))
			var got []string
			for _, h := range out.Hits {
				got = append(got, fetchView(h))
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

// TestBitbucketFetchEvidenceKeys: a hit carries exactly the evidence fields
// of the catalogue entry of SCN-642, with the facts that are not in the
// file reported as not assessed.
func TestBitbucketFetchEvidenceKeys(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, fetchInput(t, `pipelines:
  custom:
    ai-review:
      - variables:
          - name: BRANCH
            allowed-values: [main, develop]
      - step:
          script:
            - git checkout "$BRANCH"
            - claude -p "review"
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
		"agent", "allowed_values", "api_caller", "checkout_dir", "fetch_command", "file", "pipeline",
		"ref_expression", "ref_source", "repository_variables", "step",
	}
	if diff := cmp.Diff(want, keys); diff != "" {
		t.Errorf("evidence keys (-want +got):\n%s", diff)
	}
	for _, k := range []string{"api_caller", "repository_variables", "allowed_values"} {
		if s, _ := h.Evidence[k].Str(); s != "not_assessed" {
			t.Errorf("%s = %v, want not_assessed", k, h.Evidence[k])
		}
	}
	if s, _ := h.Evidence["step"].Str(); s != "custom/ai-review/0" {
		t.Errorf("step of an unnamed step = %q, want its id", s)
	}
	if h.Location.Path != bbPath || h.Location.Line != 10 {
		t.Errorf("location = %+v, want the agent line %s:10", h.Location, bbPath)
	}
}

// TestBitbucketFetchParams: the params name a data list that exists; any
// other key is refused.
func TestBitbucketFetchParams(t *testing.T) {
	t.Parallel()
	lists := rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")})
	d := rules.BitbucketUntrustedFetch{}
	if err := d.CheckParams(map[string]any{"agent_clis": "gha_agent_clis"}, lists); err != nil {
		t.Errorf("valid params refused: %v", err)
	}
	for _, p := range []map[string]any{
		{},
		{"agent_clis": "no_such_list"},
		{"agent_clis": 3},
		{"agent_clis": "gha_agent_clis", "extra": true},
	} {
		if err := d.CheckParams(p, lists); err == nil {
			t.Errorf("params %v accepted", p)
		}
	}
}
