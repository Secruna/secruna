// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse/cigitlab"
	"github.com/secruna/secruna/internal/scan/rules"
)

const glPath = ".gitlab-ci.yml"

// gitlabInput models one .gitlab-ci.yml with the GitLab parser and the
// params of rules/SCN-621.yaml and rules/SCN-622.yaml.
func gitlabInput(t *testing.T, id, file string) rules.DetectInput {
	t.Helper()
	p := cigitlab.Parse(t.Context(), cigitlab.Input{Unit: "local/acme-app", Path: glPath, Data: []byte(file)})
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: id, Version: 1}, Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"},
		Lists:  rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")}),
	}
}

// gitlabView is the location and the named evidence of a hit.
func gitlabView(h rules.DetectHit, keys ...string) string {
	parts := []string{fmt.Sprintf("%s:%d", h.Location.Path, h.Location.Line)}
	for _, k := range keys {
		v, ok := h.Evidence[k]
		switch s, isStr := v.Str(); {
		case !ok:
			parts = append(parts, k+"=<none>")
		case isStr:
			parts = append(parts, k+"="+s)
		default:
			parts = append(parts, k+"="+v.String())
		}
	}
	return strings.Join(parts, " ")
}

type gitlabCase struct {
	name, file string
	want       []string
	unassessed []rules.Unassessed
}

func runGitLabCases(t *testing.T, d rules.Detector, id string, keys []string, cases []gitlabCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := d.Detect(t.Context(), gitlabInput(t, id, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, h := range out.Hits {
				got = append(got, gitlabView(h, keys...))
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

var glSkipped = []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "the pipeline sources of an agent job are not derived from the file"}} //nolint:gochecknoglobals // read-only test oracle

// TestGitLabExposureCases: an agent job that merge request pipelines reach
// or that reads relayed text is a hit; one whose sources the model does not
// derive is not assessed, never clean (scan-rules-catalogue SCN-621;
// FR-2.20).
func TestGitLabExposureCases(t *testing.T) {
	t.Parallel()
	keys := []string{"job", "agent", "sources", "relayed", "relay_variables", "fork_gate", "id_tokens", "secrets", "variables_referenced"}
	runGitLabCases(t, rules.GitLabAgentExposure{}, "SCN-621", keys, []gitlabCase{
		{
			name: "merge request job with an ID token and a settings variable",
			file: `review:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  id_tokens:
    CLOUD: {aud: https://sts.example.com}
  variables:
    KEY: $DEPLOY_KEY
    MODEL_KEY: $ANTHROPIC_API_KEY
    BRANCH: ${CI_DEFAULT_BRANCH}
  script:
    - claude -p "review"
`,
			want: []string{glPath + `:11 job=review agent=claude sources=["merge_request_event"] relayed=false relay_variables=[] fork_gate=false id_tokens=not_assessed secrets=["CLOUD"] variables_referenced=["DEPLOY_KEY"]`},
		},
		{
			name: "relayed through AI_FLOW variables in the job's variables",
			file: `mention:
  variables:
    PROMPT: $AI_FLOW_INPUT
  script:
    - codex exec "$PROMPT"
`,
			want: []string{glPath + `:5 job=mention agent=codex sources=not_assessed relayed=true relay_variables=["AI_FLOW_INPUT"] fork_gate=false id_tokens=[] secrets=[] variables_referenced=["AI_FLOW_INPUT"]`},
		},
		{
			name: "fork gate in workflow rules, agent in before_script of default",
			file: `workflow:
  rules:
    - if: $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH != $CI_MERGE_REQUEST_PROJECT_PATH
      when: never
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
default:
  before_script:
    - claude --print "prepare"
review:
  script:
    - npm test
`,
			want: []string{glPath + `:8 job=review agent=claude sources=["merge_request_event"] relayed=false relay_variables=[] fork_gate=true id_tokens=[] secrets=[] variables_referenced=[]`},
		},
		{
			name: "agent job with underived sources is not assessed",
			file: `docs:
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
  script:
    - claude -p "update the docs"
`,
			unassessed: glSkipped,
		},
		{
			name: "merge request job without an agent call",
			file: `test:
  only: [merge_requests]
  script:
    - claude --version
    - npm test
`,
		},
		{
			name: "a script line the model does not hold is not assessed",
			file: `.tpl:
  script: [claude -p "x"]
review:
  only: [merge_requests]
  script:
    - !reference [.tpl, script]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}},
		},
		{
			name: "an unresolved include is not assessed",
			file: `include:
  - remote: https://ci.example.com/agent.yml
test:
  script: [npm test]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "an include of the pipeline is not resolved"}},
		},
	})
}

// TestGitLabFetchCases: a git command that fetches merge request code into
// the agent's directory before the agent call of the same job, with the
// shell of before_script and script shared and after_script separate
// (scan-rules-catalogue SCN-622; FR-2.20).
func TestGitLabFetchCases(t *testing.T) {
	t.Parallel()
	keys := []string{"job", "agent", "sources", "relayed", "fetch_command", "ref_expression", "checkout_dir"}
	runGitLabCases(t, rules.GitLabUntrustedFetch{}, "SCN-622", keys, []gitlabCase{
		{
			name: "merge request ref fetched and checked out",
			file: `review:
  script:
    - git fetch origin refs/merge-requests/7/head
    - git checkout FETCH_HEAD
    - claude -p "review"
`,
			want: []string{glPath + `:5 job=review agent=claude sources=not_assessed relayed=false fetch_command=git fetch origin refs/merge-requests/7/head ref_expression=refs/merge-requests/7/head checkout_dir=null`},
		},
		{
			name: "source branch through a job variable and before_script",
			file: `fix:
  only: [merge_requests, schedules]
  variables:
    SRC: $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
  before_script:
    - git checkout "$SRC"
  script:
    - codex exec "fix"
`,
			want: []string{glPath + `:8 job=fix agent=codex sources=["merge_request_event"] relayed=false fetch_command=git checkout "$SRC" ref_expression=$SRC checkout_dir=null`},
		},
		{
			name: "AI_FLOW value cloned into the agent's directory",
			file: `mention:
  script:
    - git clone --branch "$AI_FLOW_CONTEXT" https://gitlab.example.com/acme/app.git work && cd work
    - claude -p "$AI_FLOW_INPUT"
`,
			want: []string{glPath + `:4 job=mention agent=claude sources=not_assessed relayed=true fetch_command=git clone --branch "$AI_FLOW_CONTEXT" https://gitlab.example.com/acme/app.git work ref_expression=$AI_FLOW_CONTEXT checkout_dir=null`},
		},
		{
			name: "after_script is a new shell in the project directory",
			file: `review:
  script:
    - git clone --branch "$CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME" https://gitlab.example.com/acme/app.git pr
    - cd pr
  after_script:
    - claude -p "summarise"
`,
		},
		{
			name: "fetch after the agent",
			file: `review:
  script:
    - claude -p "review"
    - git fetch origin "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
`,
		},
		{
			name: "fetch into a directory the shell cannot resolve",
			file: `review:
  script:
    - git fetch origin "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
    - cd "$WORKDIR"
    - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "an unreadable line after an untrusted fetch is not assessed",
			file: `.agent:
  script: [claude -p "review"]
review:
  script:
    - git fetch origin refs/merge-requests/7/head
    - !reference [.agent, script]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}},
		},
		{
			name: "an unreadable line that may hold fetch and agent is not assessed",
			file: `.agent:
  script: [git fetch origin refs/merge-requests/7/head, claude -p "review"]
review:
  script:
    - !reference [.agent, script]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}},
		},
	})
}

// TestGitLabDetectorsIgnoreOtherPlatforms: the GitLab detectors read only
// nodes of the GitLab parser; the Bitbucket detector reads none of them.
func TestGitLabDetectorsIgnoreOtherPlatforms(t *testing.T) {
	t.Parallel()
	in := gitlabInput(t, "SCN-642", `review:
  script:
    - git fetch origin refs/merge-requests/7/head
    - claude -p "review"
`)
	out, err := rules.BitbucketUntrustedFetch{}.Detect(t.Context(), in)
	if err != nil || len(out.Hits)+len(out.Unassessed) != 0 {
		t.Errorf("bitbucket_untrusted_fetch over GitLab nodes = %+v, %v; want nothing", out, err)
	}
	bb := fetchInput(t, `pipelines:
  default:
    - step:
        script:
          - claude -p "review"
`)
	for _, d := range []rules.Detector{rules.GitLabAgentExposure{}, rules.GitLabUntrustedFetch{}} {
		out, err := d.Detect(t.Context(), bb)
		if err != nil || len(out.Hits)+len(out.Unassessed) != 0 {
			t.Errorf("%s over Bitbucket nodes = %+v, %v; want nothing", d.Name(), out, err)
		}
	}
	if !slices.Contains(rules.BuiltinDetectors().Names(), rules.GitLabUntrustedFetch{}.Name()) {
		t.Error("gitlab_untrusted_fetch is not registered")
	}
}
