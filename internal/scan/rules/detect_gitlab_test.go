// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse/cigitlab"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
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

// TestGitLabAgentCallForms: an agent call inside a nested shell, eval, a
// wrapper, a compound command or a multi-line block is found, and a job
// whose commands are not in the file (a shell script, a program or script
// from a variable, a line that does not parse) is not assessed, never clean.
func TestGitLabAgentCallForms(t *testing.T) {
	t.Parallel()
	const head = "review:\n  only: [merge_requests]\n  script:\n    - |\n      "
	hit := []string{glPath + ":4 job=review agent=claude"}
	unread := []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}}
	called := []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script or program that the job calls is not read"}}
	for _, tc := range []struct {
		name, script string
		want         []string
		unassessed   []rules.Unassessed
	}{
		{name: "sh -c", script: `sh -c "claude -p review"`, want: hit},
		{name: "nested sh -c", script: `bash -c 'sh -c "claude -p review"'`, want: hit},
		{name: "eval", script: `eval "claude -p review"`, want: hit},
		{name: "wrapper", script: `timeout 600 claude -p review`, want: hit},
		{name: "command substitution", script: `OUT="$(claude -p review)"`, want: hit},
		{name: "if block", script: "if [ -n \"$RUN\" ]; then\n        claude -p review\n      fi", want: hit},
		{name: "after a comment with a quote", script: "# don't stop\n      claude -p review", want: hit},
		{name: "here-document of a shell", script: "bash <<EOF\n      claude -p review\n      EOF", want: hit},
		{name: "called script beside a visible agent", script: "./ci/setup.sh\n      claude -p review", want: hit},
		{name: "called script", script: `./ci/review.sh`, unassessed: called},
		{name: "script of a shell", script: `bash -eo pipefail ci/review.sh all`, unassessed: called},
		{name: "sourced script", script: `. ci/review.sh`, unassessed: called},
		{name: "program from a variable", script: `$AGENT -p review`, unassessed: called},
		{name: "script from a variable", script: `sh -c "$AGENT_COMMAND"`, unassessed: called},
		{name: "a line that does not parse", script: `echo "open`, unassessed: unread},
		{name: "script made executable, agent named in text", script: "chmod +x ci/review.sh\n      echo 'claude -p review'"},
		{name: "nested shell without an agent", script: `sh -c "npm test"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.GitLabAgentExposure{}, gitlabInput(t, "SCN-621", head+tc.script+"\n"))
			var got []string
			for _, h := range out.Hits {
				got = append(got, gitlabView(h, "job", "agent"))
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

// TestGitLabMissingTemplate: a job that extends a template absent from the
// file may take its agent call or its fetch from there, so a job without a
// hit is not assessed; a hit stands, and a resolved template is read.
func TestGitLabMissingTemplate(t *testing.T) {
	t.Parallel()
	const fetch = "    - git fetch origin refs/merge-requests/7/head\n"
	for _, tc := range []struct {
		name, file string
		hits       int
		unassessed []rules.Unassessed
	}{
		{name: "no script", file: "review:\n  extends: .missing\n  only: [merge_requests]\n", unassessed: glExtendsMissing},
		{name: "no agent and no fetch in the script", file: "review:\n  extends: .missing\n  only: [merge_requests]\n  script:\n    - npm test\n", unassessed: glExtendsMissing},
		{name: "visible hit", file: "review:\n  extends: .missing\n  only: [merge_requests]\n  script:\n" + fetch + "    - claude -p review\n", hits: 1},
		{name: "resolved template", file: ".tpl:\n  script:\n    - npm test\nreview:\n  extends: .tpl\n  only: [merge_requests]\n"},
	} {
		for _, d := range []rules.Detector{rules.GitLabAgentExposure{}, rules.GitLabUntrustedFetch{}} {
			t.Run(d.Name()+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				out := dettest.Run(t, d, gitlabInput(t, "SCN-621", tc.file))
				if len(out.Hits) != tc.hits {
					t.Errorf("hits = %v, want %d", out.Hits, tc.hits)
				}
				if diff := cmp.Diff(tc.unassessed, out.Unassessed); diff != "" {
					t.Errorf("unassessed (-want +got):\n%s", diff)
				}
			})
		}
	}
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
			name: "merge request ref path fetched and checked out",
			file: `review:
  script:
    - git fetch origin "$CI_MERGE_REQUEST_REF_PATH"
    - git checkout FETCH_HEAD
    - claude -p "review"
`,
			want: []string{glPath + `:5 job=review agent=claude sources=not_assessed relayed=false fetch_command=git fetch origin "$CI_MERGE_REQUEST_REF_PATH" ref_expression=$CI_MERGE_REQUEST_REF_PATH checkout_dir=null`},
		},
		{
			name: "source project of a fork cloned into the agent's directory",
			file: `review:
  script:
    - git clone "$CI_MERGE_REQUEST_SOURCE_PROJECT_URL" fork && cd fork
    - claude -p "review"
`,
			want: []string{glPath + `:4 job=review agent=claude sources=not_assessed relayed=false fetch_command=git clone "$CI_MERGE_REQUEST_SOURCE_PROJECT_URL" fork ref_expression=$CI_MERGE_REQUEST_SOURCE_PROJECT_URL checkout_dir=null`},
		},
		{
			name: "external pull request commit checked out",
			file: `review:
  script:
    - git checkout "$CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_SHA"
    - codex exec "review"
`,
			want: []string{glPath + `:4 job=review agent=codex sources=not_assessed relayed=false fetch_command=git checkout "$CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_SHA" ref_expression=$CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_SHA checkout_dir=null`},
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

// TestGitLabEvidenceIsTheCatalogueEntry: every hit of SCN-621 and SCN-622
// carries exactly the evidence fields of its catalogue entry, and the rule
// file declares exactly those fields (scan-rules-catalogue SCN-621, SCN-622,
// field "Evidence"; FR-2.20).
func TestGitLabEvidenceIsTheCatalogueEntry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id   string
		d    rules.Detector
		file string
		keys []string // the catalogue entry's Evidence field, in its order
	}{
		{"SCN-621", rules.GitLabAgentExposure{}, `review:
  only: [merge_requests]
  script:
    - claude -p "review"
`, []string{
			"file", "job", "sources", "agent", "relayed", "relay_variables", "fork_gate", "id_tokens", "secrets",
			"variables_referenced", "settings_variables", "fork_pipelines_in_parent", "relay_gate",
		}},
		{"SCN-622", rules.GitLabUntrustedFetch{}, `review:
  script:
    - git fetch origin refs/merge-requests/7/head
    - git checkout FETCH_HEAD
    - claude -p "review"
`, []string{"file", "job", "sources", "relayed", "fetch_command", "ref_expression", "checkout_dir", "agent", "relay_gate"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			want := slices.Sorted(slices.Values(tc.keys))
			out, err := tc.d.Detect(t.Context(), gitlabInput(t, tc.id, tc.file))
			if err != nil || len(out.Hits) != 1 {
				t.Fatalf("Detect = %+v, %v; want one hit", out, err)
			}
			if got := slices.Sorted(maps.Keys(out.Hits[0].Evidence)); !slices.Equal(got, want) {
				t.Errorf("hit evidence = %v, want %v", got, want)
			}
			data, err := os.ReadFile("../../../rules/" + tc.id + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			r, err := rules.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(r.Report.Evidence)); !slices.Equal(got, want) {
				t.Errorf("rule evidence = %v, want %v", got, want)
			}
		})
	}
}

// TestGitLabJobsKeepStepsInTheirFile: two pipeline files of one unit that
// each define a job of the same name keep their own lines. Each agent job
// is reported in its own file, and a shell variable set in one file's job
// does not reach the other file's agent call (shared GitLab job walk).
func TestGitLabJobsKeepStepsInTheirFile(t *testing.T) {
	t.Parallel()
	const other = "ci/review.gitlab-ci.yml"
	in := gitlabInput(t, "SCN-621", `review:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - export T="$CI_MERGE_REQUEST_TITLE"
    - claude -p "Review"
`)
	p := cigitlab.Parse(t.Context(), cigitlab.Input{Unit: "local/acme-app", Path: other, Data: []byte(`review:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - codex exec "Review $T"
`)})
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	in.Nodes = model.NewIndex(append(in.Nodes.Nodes(), p.Nodes...)...)
	for _, tc := range []struct {
		d    rules.Detector
		want []string
	}{
		{rules.GitLabAgentExposure{}, []string{glPath + ":6 file=" + glPath + " job=review agent=claude", other + ":5 file=" + other + " job=review agent=codex"}},
		{rules.GitLabUntrustedText{}, nil},
	} {
		out, err := tc.d.Detect(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range out.Hits {
			got = append(got, gitlabView(h, "file", "job", "agent"))
		}
		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("%s hits (-want +got):\n%s", tc.d.Name(), diff)
		}
		if len(out.Unassessed) != 0 {
			t.Errorf("%s unassessed: %v", tc.d.Name(), out.Unassessed)
		}
	}
}

// TestGitLabJobsSkipEmptyJobInAnotherFile checks hit and unassessed ownership
// when an earlier pipeline has a same-named job without script steps.
func TestGitLabJobsSkipEmptyJobInAnotherFile(t *testing.T) {
	t.Parallel()
	const other = "ci/review.gitlab-ci.yml"
	in := gitlabInput(t, "SCN-624", "review:\n  trigger: acme/downstream\n")
	p := cigitlab.Parse(t.Context(), cigitlab.Input{Unit: in.Unit, Path: other, Data: []byte(`review:
  only: [merge_requests]
  variables:
    ABOUT: [a, b]
  script:
    - claude -p "$CI_MERGE_REQUEST_TITLE"
`)})
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	in.Nodes = model.NewIndex(append(in.Nodes.Nodes(), p.Nodes...)...)
	for _, d := range []rules.Detector{rules.GitLabAgentExposure{}, rules.GitLabUntrustedText{}} {
		t.Run(d.Name(), func(t *testing.T) {
			out := dettest.Run(t, d, in)
			var got []string
			for _, h := range out.Hits {
				got = append(got, gitlabView(h, "file", "job"))
			}
			want := []string{other + ":6 file=" + other + " job=review"}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			var wantUnassessed []rules.Unassessed
			if d.Name() == "gitlab_untrusted_text" {
				wantUnassessed = []rules.Unassessed{{Path: other, Reason: "input_unparsed", Detail: "a variable of the agent job cannot be read"}}
			}
			if diff := cmp.Diff(wantUnassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestGitLabJobsKeepInheritedSteps checks that a template's before_script
// shares the consuming job's shell even though the source files differ.
func TestGitLabJobsKeepInheritedSteps(t *testing.T) {
	t.Parallel()
	const template = "ci/defaults.yml"
	in := gitlabInput(t, "SCN-624", "review: {}\n")
	p := cigitlab.Parse(t.Context(), cigitlab.Input{
		Unit: in.Unit, Path: glPath,
		Data: []byte("include: [ci/defaults.yml]\nreview:\n  script: [claude -p \"$ABOUT\"]\n"),
		ReadFile: func(_ context.Context, path string, _ int64) ([]byte, error) {
			if path != template {
				t.Fatalf("unexpected include: %s", path)
			}
			return []byte("default:\n  before_script: [export ABOUT=\"$CI_MERGE_REQUEST_TITLE\"]\n"), nil
		},
	})
	if len(p.Diagnostics) != 0 || len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	in.Nodes = model.NewIndex(p.Nodes...)
	out := dettest.Run(t, rules.GitLabUntrustedText{}, in)
	var got []string
	for _, h := range out.Hits {
		got = append(got, gitlabView(h, "file", "job", "variable"))
	}
	want := []string{glPath + ":3 file=" + glPath + " job=review variable=CI_MERGE_REQUEST_TITLE"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hits (-want +got):\n%s", diff)
	}
	if len(out.Unassessed) != 0 {
		t.Errorf("unexpected unassessed records: %v", out.Unassessed)
	}
}

// TestGitLabFetchBypassCombination: a finding of SCN-625 in the same
// pipeline file raises SCN-622 to critical, one in another file does not
// (scan-rules-catalogue SCN-622).
func TestGitLabFetchBypassCombination(t *testing.T) {
	t.Parallel()
	score := func(id, file string) engine.Scored {
		t.Helper()
		r := circleAgentPlan(t, id).Rule
		f := engine.Finding{RuleID: id, Unit: "local/acme-app", Scope: "project", Location: engine.Location{Path: file}}
		s, err := engine.Score(engine.Input{Rule: r, Finding: f, When: func(*rules.Condition) rules.Tri { return rules.False }})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for file, want := range map[string]string{glPath: "critical", "ci/other.yml": "high"} {
		got, err := engine.Combine([]engine.Scored{score("SCN-622", glPath), score("SCN-625", file)})
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Severity != want {
			t.Errorf("SCN-625 in %s: SCN-622 is %s, want %s", file, got[0].Severity, want)
		}
	}
}

// TestGitLabDetectorsPropertyNeverClean: on random script lines in a job
// that extends a template missing from the file, neither detector panics,
// two runs agree, every hit is at a line of the file, and the job is a hit
// or not assessed, never clean.
func TestGitLabDetectorsPropertyNeverClean(t *testing.T) {
	t.Parallel()
	fragments := []string{
		"\ngit fetch origin refs/merge-requests/7/head\n", "\nclaude -p x\n", "git fetch origin ", "git checkout ", "git clone ", "refs/merge-requests/7/head", "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
		"${AI_FLOW_INPUT}", "$TRIGGER_PAYLOAD", "claude -p x", "codex exec ", "sh -c ", "eval ", "cd work", "cd $DIR", "X=", "$X", "./run.sh",
		"$(", ")", "`", "'", "\"", "\\", " && ", " | ", "; ", " ", "\n", "\nif true; then ", "\nfi\n", " <<EOF\n", "\nEOF\n", "#", "{", "}", "\u00e9",
	}
	r := rand.New(rand.NewPCG(62, 2026)) //nolint:gosec // G404: deterministic test input, not a secret
	hits := map[string]int{}
	for range 2000 {
		var script strings.Builder
		for range r.IntN(14) {
			script.WriteString(fragments[r.IntN(len(fragments))])
		}
		file := "review:\n  extends: .missing\n  only: [merge_requests]\n  script:\n    - |\n      :\n      " +
			strings.ReplaceAll(script.String(), "\n", "\n      ") + "\n"
		for _, d := range []rules.Detector{rules.GitLabAgentExposure{}, rules.GitLabUntrustedFetch{}} {
			in := gitlabInput(t, "SCN-621", file)
			out, err := d.Detect(t.Context(), in)
			if err != nil {
				t.Fatalf("%s: %v\n%s", d.Name(), err, file)
			}
			again, err := d.Detect(t.Context(), in)
			if err != nil || fmt.Sprint(out) != fmt.Sprint(again) {
				t.Fatalf("%s: two runs differ (%v)\n%s", d.Name(), err, file)
			}
			if len(out.Hits)+len(out.Unassessed) == 0 {
				t.Fatalf("%s: the job is clean\n%s", d.Name(), file)
			}
			for _, h := range out.Hits {
				if h.Location.Path != glPath || h.Location.Line < 1 || h.Location.Line > strings.Count(file, "\n") {
					t.Fatalf("%s: hit at %v\n%s", d.Name(), h.Location, file)
				}
			}
			hits[d.Name()] += len(out.Hits)
		}
	}
	if len(hits) != 2 || hits["gitlab_agent_exposure"] == 0 || hits["gitlab_untrusted_fetch"] == 0 {
		t.Errorf("the inputs do not reach both detectors' hits: %v", hits)
	}
}
