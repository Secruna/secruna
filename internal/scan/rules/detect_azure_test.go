// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

const azPath = "azure-pipelines.yml"

// The reason prefix and the details of the unassessed records the cases expect.
const (
	azSkipped   = "rule_skipped: "
	azStep      = "a step of the agent job cannot be read"
	azTaskAgent = "a task without an inline script may run an agent"
	azTaskFetch = "a task after an untrusted fetch may run an agent"
	azTemplate  = "a git command with a template parameter cannot be judged"
	azTriggers  = "the runs that reach the job cannot be judged"
)

// azHead is the part of a pipeline before the steps of the job review: a
// push and pull-request pipeline whose steps start on line 7.
const azHead = `trigger:
  branches:
    include: [main]
jobs:
  - job: review
    steps:
`

// azFiles holds the local templates of a test pipeline.
type azFiles map[string]string

func (m azFiles) Open(name string) (io.ReadCloser, error) {
	s, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

// azInput models one azure-pipelines.yml with the Azure parser and the
// params of rules/SCN-631.yaml and SCN-632.yaml.
func azInput(t *testing.T, rule, file string, templates azFiles) rules.DetectInput {
	t.Helper()
	u := parse.UnitInput{ID: "local/acme-app", Kind: "repository"}
	f := parse.FileInput{Path: azPath, Client: ciazure.Platform, Scope: model.ScopeProject, Format: "yaml", Data: []byte(file)}
	p := ciazure.Model(t.Context(), u, f, templates)
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: rule, Version: 1}, Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"},
		Lists:  rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")}),
	}
}

// azText renders an evidence value: a string as is, a list as [a b], a
// missing key as <none>.
func azText(h rules.DetectHit, k string) string {
	v, ok := h.Evidence[k]
	switch {
	case !ok:
		return "<none>"
	case v.Kind() == model.KindList:
		var items []string
		for _, it := range v.Items() {
			s, _ := it.Str()
			items = append(items, s)
		}
		return "[" + strings.Join(items, " ") + "]"
	}
	if s, isStr := v.Str(); isStr {
		return s
	}
	return v.String()
}

// azUnassessed renders each unassessed record as "reason: detail", so a
// case shows which branch produced it.
func azUnassessed(out rules.DetectOutput) []string {
	var got []string
	for _, u := range out.Unassessed {
		if u.Path != azPath {
			got = append(got, "path "+u.Path)
		}
		got = append(got, u.Reason+": "+u.Detail)
	}
	return got
}

func azExposureView(h rules.DetectHit) string {
	return fmt.Sprintf("%s:%d job=%s agent=%s pr=%s hooks=%s groups=%s secrets=%s token=%s",
		h.Location.Path, h.Location.Line, azText(h, "job"), azText(h, "agent"), azText(h, "pr_trigger"),
		azText(h, "webhooks"), azText(h, "variable_groups"), azText(h, "env_secrets"), azText(h, "token_to_agent"))
}

func azFetchView(h rules.DetectHit) string {
	related := 0
	if len(h.Related) > 0 {
		related = h.Related[0].Line
	}
	return fmt.Sprintf("%s:%d fetch@%d job=%s triggers=%s agent=%s source=%s ref=%s",
		h.Location.Path, h.Location.Line, related, azText(h, "job"), azText(h, "triggers"), azText(h, "agent"),
		azText(h, "ref_source"), azText(h, "ref_expression"))
}

// TestAzureAgentExposureCases: every agent job matches, with what the file
// adds (variable groups, secret mappings, the job token); facts outside the
// file are not_assessed, and a step that cannot be read is unassessed,
// never clean (scan-rules-catalogue SCN-631; FR-2.20).
func TestAzureAgentExposureCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file string
		templates  azFiles
		want       []string
		unassessed []string // "reason: detail" of each record
	}{
		{
			name: "secret mapping and a variable group",
			file: "variables:\n  - group: acme-ai\n  - name: depth\n    value: short\n" + azHead +
				"      - script: claude -p \"review\"\n        env:\n          ANTHROPIC_API_KEY: $(ANTHROPIC_API_KEY)\n          KEY: $(acmeKey)\n          DEPTH: $(depth)\n          ID: $(Build.BuildId)\n",
			want: []string{azPath + ":11 job=review agent=claude pr=absent hooks=[] groups=[acme-ai] secrets=[KEY] token=false"},
		},
		{
			name: "predefined mappings are no secret",
			file: azHead + "      - script: claude -p \"review\"\n        env:\n          OUT: $(Common.TestResultsDirectory)\n          CI: $(TF_BUILD)\n          TRY: $(Checks.StageAttempt)\n",
			want: []string{azPath + ":7 job=review agent=claude pr=absent hooks=[] groups=[] secrets=[] token=false"},
		},
		{
			name: "the token macro in the script text",
			file: "pr: none\n" + azHead + "      - bash: codex exec \"triage with the token $(System.AccessToken)\"\n",
			want: []string{azPath + ":8 job=review agent=codex pr=none hooks=[] groups=[] secrets=[] token=true"},
		},
		{
			name:       "a script the model redacts as a secret is unassessed",
			file:       azHead + "      - bash: TOKEN=$(System.AccessToken) codex exec \"triage\"\n",
			unassessed: []string{azSkipped + azStep},
		},
		{
			name:       "a task without an inline script is unassessed",
			file:       azHead + "      - checkout: self\n      - task: AcmeReview@1\n        inputs:\n          mode: review\n",
			unassessed: []string{azSkipped + azTaskAgent},
		},
		{
			name:       "an agent step and a task without a script: the hit and the record",
			file:       azHead + "      - task: AcmeReview@1\n      - script: claude -p \"review\"\n",
			want:       []string{azPath + ":8 job=review agent=claude pr=absent hooks=[] groups=[] secrets=[] token=false"},
			unassessed: []string{azSkipped + azTaskAgent},
		},
		{
			name: "a checkout before the agent may persist the token",
			file: "pr:\n  branches:\n    include: [main]\n" + azHead + "      - checkout: self\n      - script: claude -p \"review\"\n",
			want: []string{azPath + ":11 job=review agent=claude pr=not_assessed hooks=[] groups=[] secrets=[] token=not_assessed"},
		},
		{
			name: "webhook pipeline: the webhook names",
			file: "resources:\n  webhooks:\n    - webhook: hook\n      connection: acme\n    - webhook: other\n      connection: acme\n" + azHead + "      - script: claude -p \"review\"\n",
			want: []string{azPath + ":13 job=review agent=claude pr=absent hooks=[hook other] groups=[] secrets=[] token=false"},
		},
		{
			name: "a pipeline resource trigger without a named webhook: webhooks not_assessed",
			file: "resources:\n  pipelines:\n    - pipeline: up\n      source: acme-build\n      trigger: true\n" + azHead + "      - script: claude -p \"review\"\n",
			want: []string{azPath + ":12 job=review agent=claude pr=absent hooks=not_assessed groups=[] secrets=[] token=false"},
		},
		{
			name: "AzureCLI inline script",
			file: azHead + "      - task: AzureCLI@2\n        inputs:\n          inlineScript: copilot -p \"fix\"\n",
			want: []string{azPath + ":7 job=review agent=copilot pr=absent hooks=[] groups=[] secrets=[] token=false"},
		},
		{
			name: "same job id in two stages keeps each job's groups",
			file: "stages:\n  - stage: a\n    variables:\n      - group: g-a\n    jobs:\n      - job: review\n        steps:\n          - script: echo build\n" +
				"  - stage: b\n    variables:\n      - group: g-b\n    jobs:\n      - job: review\n        steps:\n          - script: claude -p \"review\"\n",
			want: []string{azPath + ":15 job=review agent=claude pr=absent hooks=[] groups=[g-b] secrets=[] token=false"},
		},
		{
			name:      "a local template step points at the template file",
			file:      azHead + "      - template: ci/agent.yml\n",
			templates: azFiles{"ci/agent.yml": "steps:\n  - script: echo one\n  - script: claude -p \"review\"\n"},
			want:      []string{"ci/agent.yml:3 job=review agent=claude pr=absent hooks=[] groups=[] secrets=[] token=false"},
		},
		{
			name: "no agent call",
			file: azHead + "      - script: claude --version\n      - script: echo \"claude -p\"\n",
		},
		{
			name:       "a step script that is not text is unassessed",
			file:       azHead + "      - script:\n          nested: claude -p review\n",
			unassessed: []string{"input_unparsed: " + azStep},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.AzureAgentExposure{}, azInput(t, "SCN-631", tc.file, tc.templates))
			var got []string
			for _, h := range out.Hits {
				got = append(got, azExposureView(h))
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if d := cmp.Diff(tc.unassessed, azUnassessed(out)); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestAzureUntrustedFetchCases: where the ref of a git command comes from
// (refs/pull/, contributor variables as macro, environment variable or step
// env, runtime and webhook parameters, queue-time variables), which runs
// are checked, and what cannot be judged (scan-rules-catalogue SCN-632;
// FR-2.20).
func TestAzureUntrustedFetchCases(t *testing.T) {
	t.Parallel()
	agent := "      - script: claude -p \"review\"\n"
	cases := []struct {
		name, file string
		templates  azFiles
		want       []string
		unassessed []string // "reason: detail" of each record
	}{
		{
			name: "pull ref fetched in one step, agent in the next",
			file: azHead + "      - script: git fetch origin refs/pull/7/head && git checkout FETCH_HEAD\n" + agent,
			want: []string{azPath + ":8 fetch@7 job=review triggers=[IndividualCI PullRequest] agent=claude source=pull_ref ref=refs/pull/7/head"},
		},
		{
			name: "contributor variable as a macro",
			file: azHead + "      - script: git fetch origin $(System.PullRequest.SourceBranch) && git checkout FETCH_HEAD && claude -p \"review\"\n",
			want: []string{azPath + ":7 fetch@7 job=review triggers=[IndividualCI PullRequest] agent=claude source=contributor_variable ref=$(System.PullRequest.SourceBranch)"},
		},
		{
			name: "contributor variable as an environment variable",
			file: azHead + "      - bash: git checkout \"$SYSTEM_PULLREQUEST_SOURCEBRANCH\"\n" + agent,
			want: []string{azPath + ":8 fetch@7 job=review triggers=[IndividualCI PullRequest] agent=claude source=contributor_variable ref=$SYSTEM_PULLREQUEST_SOURCEBRANCH"},
		},
		{
			name: "step env mapping of a contributor variable",
			file: azHead + "      - bash: git fetch origin \"$REF\" && git checkout FETCH_HEAD\n        env:\n          REF: $(System.PullRequest.SourceRepositoryURI)\n" + agent,
			want: []string{azPath + ":10 fetch@7 job=review triggers=[IndividualCI PullRequest] agent=claude source=contributor_variable ref=$REF"},
		},
		{
			name: "undeclared variable may be set at queue time",
			file: azHead + "      - script: git fetch origin $(prRef) && git checkout FETCH_HEAD\n" + agent,
			want: []string{azPath + ":8 fetch@7 job=review triggers=[IndividualCI PullRequest Manual] agent=claude source=queue_variable ref=$(prRef)"},
		},
		{
			name: "declared and predefined variables are not untrusted",
			file: "variables:\n  prRef: main\n" + azHead + "      - script: git fetch origin $(prRef) $(Build.SourceBranch) && git checkout FETCH_HEAD\n" + agent,
		},
		{
			name: "dotted parameter without a resource trigger is a runtime parameter",
			file: "trigger: none\n" + strings.TrimPrefix(azHead, "trigger:\n  branches:\n    include: [main]\n") +
				"      - script: git fetch origin ${{ parameters.pr.ref }}\n" + agent,
			want: []string{azPath + ":6 fetch@5 job=review triggers=[PullRequest Manual] agent=claude source=parameter ref=${{ parameters.pr.ref }}"},
		},
		{
			name: "a Build.Reason condition is not judged for a parameter: unassessed",
			file: "trigger: none\njobs:\n  - job: review\n    condition: eq(variables['Build.Reason'], 'PullRequest')\n    steps:\n" +
				"      - script: git fetch origin ${{ parameters.prRef }}\n" + agent,
			unassessed: []string{azSkipped + azTriggers},
		},
		{
			name: "a Build.Reason condition that lets manual runs through is unassessed",
			file: "trigger: none\njobs:\n  - job: review\n    condition: ne(variables['Build.Reason'], 'Schedule')\n    steps:\n" +
				"      - script: git fetch origin ${{ parameters.ref }} && git checkout FETCH_HEAD\n" + agent,
			unassessed: []string{azSkipped + azTriggers},
		},
		{
			name:       "a template parameter takes its value from the caller",
			file:       azHead + "      - template: ci/fetch.yml\n        parameters:\n          ref: main\n",
			templates:  azFiles{"ci/fetch.yml": "parameters:\n  - name: ref\nsteps:\n  - script: git fetch origin ${{ parameters.ref }}\n  - script: claude -p \"review\"\n"},
			unassessed: []string{azSkipped + azTemplate},
		},
		{
			name:       "a task after the fetch may run an agent",
			file:       azHead + "      - script: git fetch origin refs/pull/7/head && git checkout FETCH_HEAD\n      - task: AcmeReview@1\n",
			unassessed: []string{azSkipped + azTaskFetch},
		},
		{
			name:       "no trigger left for the job: unassessed",
			file:       "trigger: none\njobs:\n  - job: review\n    condition: ne(variables['Build.Reason'], 'PullRequest')\n    steps:\n      - script: git fetch origin refs/pull/7/head\n" + agent,
			unassessed: []string{azSkipped + azTriggers},
		},
		{
			name:       "trigger none: a template parameter fetch a queued run sets is unassessed",
			file:       "trigger: none\njobs:\n  - job: review\n    steps:\n      - template: ci/fetch.yml\n",
			templates:  azFiles{"ci/fetch.yml": "parameters:\n  - name: ref\nsteps:\n  - script: git fetch origin ${{ parameters.ref }}\n  - script: claude -p \"review\"\n"},
			unassessed: []string{azSkipped + azTemplate},
		},
		{
			name:       "trigger none: a task after a queue-time variable fetch is unassessed",
			file:       "trigger: none\njobs:\n  - job: review\n    steps:\n      - script: git fetch origin $(prRef) && git checkout FETCH_HEAD\n      - task: AcmeReview@1\n",
			unassessed: []string{azSkipped + azTaskFetch},
		},
		{
			name:       "trigger none: a task after a runtime parameter fetch is unassessed",
			file:       "trigger: none\njobs:\n  - job: review\n    steps:\n      - script: git fetch origin ${{ parameters.ref }} && git checkout FETCH_HEAD\n      - task: AcmeReview@1\n",
			unassessed: []string{azSkipped + azTaskFetch},
		},
		{
			name:       "trigger none: an unreadable step after a runtime parameter fetch is unassessed",
			file:       "trigger: none\njobs:\n  - job: review\n    steps:\n      - script: git fetch origin ${{ parameters.ref }} && git checkout FETCH_HEAD\n      - bash: TOKEN=$(System.AccessToken) codex exec \"triage\"\n",
			unassessed: []string{azSkipped + azStep},
		},
		{
			name: "trigger none: a task after a pull ref fetch runs only for pull requests",
			file: "trigger: none\njobs:\n  - job: review\n    steps:\n      - script: git fetch origin refs/pull/7/head && git checkout FETCH_HEAD\n      - task: AcmeReview@1\n",
		},
		{
			name: "fetch into another directory",
			file: azHead + "      - script: git clone --branch $(System.PullRequest.SourceBranch) https://dev.example.com/acme/app pr-src\n" + agent,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.AzureUntrustedFetch{}, azInput(t, "SCN-632", tc.file, tc.templates))
			var got []string
			for _, h := range out.Hits {
				got = append(got, azFetchView(h))
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if d := cmp.Diff(tc.unassessed, azUnassessed(out)); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}
