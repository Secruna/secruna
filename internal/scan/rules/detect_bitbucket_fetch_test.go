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

// backtickRef reads a pull request's commit in an old-style command
// substitution.
const backtickRef = "`curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.commit.hash`"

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
			// checkout_dir is null: the fetch went into the agent's directory.
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git clone --branch \"${BRANCH}\" https://bitbucket.example.com/acme/app.git work ref=${BRANCH}"},
		},
		{
			name: "git with global options and a path",
			file: custom + `            - git -c advice.detachedHead=false -C . fetch origin "$BRANCH"
            - /usr/bin/git --no-pager checkout FETCH_HEAD
            - claude -p "review"
`,
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git -c advice.detachedHead=false -C . fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "git pull of a variable's branch",
			file: custom + `            - git pull origin "$BRANCH"
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git pull origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "pull-request API ref in backticks",
			file: push + "            - git checkout " + backtickRef + "\n" + `            - claude -p "review"
`,
			want: []string{bbPath + ":8 fetch@7 pipeline=branches/main step=review agent=claude source=pr_api dir=null cmd=git checkout " + backtickRef + " ref=" + backtickRef},
		},
		{
			name: "fetch inside sh -c",
			file: custom + `            - sh -c 'git fetch origin "$BRANCH" && git checkout FETCH_HEAD'
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch inside bash with an option that takes a value",
			file: custom + `            - bash -euo pipefail -c 'git fetch origin "$BRANCH"'
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch inside sh -c with escaped quotes",
			file: custom + `            - sh -c "git fetch origin \"$BRANCH\""
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "cd inside sh -c does not move the step",
			file: custom + `            - sh -c 'cd pr && git fetch origin "$BRANCH"'
            - claude -p "review"
`,
		},
		{
			name: "git with a separate work tree cannot be judged",
			file: custom + `            - git --git-dir=pr/.git --work-tree=pr fetch origin "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "other git command with an untrusted value",
			file: custom + `            - git remote add pr "https://bitbucket.example.com/$BRANCH.git" && git fetch pr
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a git command with an untrusted value cannot be judged"}},
		},
		{
			name: "fetch inside eval",
			file: custom + `            - eval "git fetch origin $BRANCH"
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin $BRANCH ref=$BRANCH"},
		},
		{
			name: "command named by an untrusted value",
			file: custom + `            - eval "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a command built from an untrusted value cannot be judged"}},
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
		{
			name: "variable exported before the fetch",
			file: custom + `            - export REF="$BRANCH"
            - git fetch origin "$REF"
            - claude -p "review"
`,
			want: []string{bbPath + ":11 fetch@10 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "two variables set in one command",
			file: custom + `            - MODE=fast REF="$BRANCH"
            - git fetch origin "$REF"
            - claude -p "review"
`,
			want: []string{bbPath + ":11 fetch@10 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "variable replaced with plain text",
			file: custom + `            - REF="$BRANCH"
            - export REF=main
            - git fetch origin "$REF"
            - claude -p "review"
`,
		},
		{
			name: "fetch in a subshell",
			file: custom + `            - (git fetch origin "$BRANCH" && git checkout FETCH_HEAD)
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "subshell in another directory does not move the step",
			file: custom + `            - (cd pr && git fetch origin "$BRANCH")
            - claude -p "review"
`,
		},
		{
			name: "agent in the subshell of the fetch",
			file: custom + `            - (cd pr && git fetch origin "$BRANCH" && claude -p "review") > review.txt
`,
			want: []string{bbPath + ":9 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch in a conditional",
			file: custom + `            - if [ -n "$BRANCH" ]; then git fetch origin "$BRANCH"; fi
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch in a case branch",
			file: custom + `            - case "$MODE" in pr) git fetch origin "$BRANCH" ;; esac
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch in a loop over the variable",
			file: custom + `            - for r in $BRANCH; do git fetch origin "$r"; done
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$r\" ref=$r"},
		},
		{
			name: "pushd and popd around the fetch",
			file: custom + `            - pushd pr && git fetch origin "$BRANCH" && popd
            - claude -p "review"
`,
		},
		{
			name: "agent after pushd into the clone",
			file: custom + `            - git clone -b "$BRANCH" https://bitbucket.example.com/acme/app.git work
            - pushd work
            - claude -p "review"
`,
			want: []string{bbPath + ":11 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git clone -b \"$BRANCH\" https://bitbucket.example.com/acme/app.git work ref=$BRANCH"},
		},
		{
			name: "popd without pushd",
			file: custom + `            - git fetch origin "$BRANCH"
            - popd
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "fetch and agent under a time limit",
			file: custom + `            - timeout 60 git fetch origin "$BRANCH"
            - timeout --foreground 600 claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=timeout 60 git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "agent started by a package runner",
			file: custom + `            - git fetch origin "$BRANCH"
            - npx -y @anthropic-ai/claude-code@1.0.0 -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=custom/ai-review step=review agent=claude source=custom_variable dir=null cmd=git fetch origin \"$BRANCH\" ref=$BRANCH"},
		},
		{
			name: "fetch under an unknown wrapper",
			file: custom + `            - retry 3 git fetch origin "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a git command with an untrusted value cannot be judged"}},
		},
		{
			name: "agent under an unknown wrapper",
			file: custom + `            - git fetch origin "$BRANCH"
            - retry 3 claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a command after an untrusted fetch may run an agent"}},
		},
		{
			name: "agent under an unknown wrapper outside the fetched directory",
			file: custom + `            - git -C pr fetch origin "$BRANCH"
            - retry 3 claude -p "review"
`,
		},
		{
			name: "pull-request API answer read from a file",
			file: push + `            - curl -s -o pr.json https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7
            - REF=$(jq -r .source.branch.name pr.json)
            - git fetch origin "$REF"
            - claude -p "review"
`,
			want: []string{bbPath + ":10 fetch@9 pipeline=branches/main step=review agent=claude source=pr_api dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "pull-request API answer piped into a file",
			file: push + `            - curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.commit.hash > ref.txt
            - git checkout "$(cat ref.txt)"
            - claude -p "review"
`,
			want: []string{bbPath + ":9 fetch@8 pipeline=branches/main step=review agent=claude source=pr_api dir=null cmd=git checkout \"$(cat ref.txt)\" ref=$(cat ref.txt)"},
		},
		{
			name: "pull-request API answer piped into read",
			file: push + `            - curl -s https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/7 | jq -r .source.branch.name | while read -r REF; do git fetch origin "$REF"; done
            - claude -p "review"
`,
			want: []string{bbPath + ":8 fetch@7 pipeline=branches/main step=review agent=claude source=pr_api dir=null cmd=git fetch origin \"$REF\" ref=$REF"},
		},
		{
			name: "function called with the variable",
			file: custom + `            - fetch_pr() { git fetch origin "$1"; }
            - fetch_pr "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script or function called with an untrusted value cannot be judged"}},
		},
		{
			name: "function keyword",
			file: custom + `            - function fetch_pr { git fetch origin "$1"; }
            - fetch_pr "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script or function called with an untrusted value cannot be judged"}},
		},
		{
			name: "function with a space before its parentheses",
			file: custom + `            - fetch_pr () { git fetch origin "$1"; }
            - fetch_pr "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script or function called with an untrusted value cannot be judged"}},
		},
		{
			name: "file name inside another word",
			file: custom + `            - echo "$BRANCH" > ref
            - git checkout "$(cat refs.txt)"
            - claude -p "review"
`,
		},
		{
			name: "repository script called with the variable",
			file: custom + `            - ./scripts/checkout.sh "$BRANCH"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script or function called with an untrusted value cannot be judged"}},
		},
		{
			name: "shell script called with the variable, no agent",
			file: custom + `            - bash scripts/notify.sh "$BRANCH"
            - make test
`,
		},
		{
			name: "variable of script used in after-script",
			file: custom + `            - REF="$BRANCH"
          after-script:
            - git fetch origin "$REF"
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a git command with a variable of an earlier phase cannot be judged"}},
		},
		{
			name: "variable of script set again in after-script",
			file: custom + `            - REF="$BRANCH"
          after-script:
            - REF=main
            - git fetch origin "$REF"
            - claude -p "review"
`,
		},
		{
			name: "directory of script unknown in after-script",
			file: custom + `            - git clone -b "$BRANCH" https://bitbucket.example.com/acme/app.git work
            - cd work
          after-script:
            - claude -p "review"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}},
		},
		{
			name: "comment that names a fetch",
			file: custom + `            - |
              # retry git fetch origin "$BRANCH"
              claude -p "review"
`,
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

// TestBitbucketFetchEmptyPhase: a step line without a phase starts in the
// clone directory with no shell variable, like any other.
func TestBitbucketFetchEmptyPhase(t *testing.T) {
	t.Parallel()
	in := fetchInput(t, `pipelines:
  custom:
    ai-review:
      - variables:
          - name: BRANCH
      - step:
          name: review
          script:
            - REF=$BRANCH
            - git fetch origin "$REF"
            - claude -p "review"
`)
	nodes := in.Nodes.Nodes()
	for i := range nodes {
		if nodes[i].Kind != model.KindCIStep {
			continue
		}
		fields := slices.Clone(nodes[i].Fields)
		for k := range fields {
			if fields[k].Key == "phase" {
				fields[k].Value = model.NewString("", "", model.Loc{})
			}
		}
		nodes[i].Fields = fields
	}
	in.Nodes = model.NewIndex(nodes...)
	out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, in)
	if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
		t.Errorf("got %d hits and %v, want 1 hit and nothing unassessed", len(out.Hits), out.Unassessed)
	}
}

// TestBitbucketFetchEvidenceKeys: a hit carries exactly the evidence fields
// of the catalogue entry of SCN-642 (file, pipeline, step, fetch_command,
// ref_expression, ref_source, allowed_values, api_caller, checkout_dir,
// agent, repository_variables), with the facts that are not in the file
// reported as not assessed.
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
