// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// The values of variables: entries are kept under reachable_variables.env,
// scoped pipeline -> stage -> job -> template as the names are: an inner
// scope overrides an outer one and a sibling job sees none of another job's
// entries. Group entries carry no value, and vars and groups stay as before.
func TestReachableVariableValues(t *testing.T) {
	t.Parallel()
	m := &memFiles{files: map[string]string{"t/vars.yml": "variables:\n- name: FROM_TEMPLATE\n  value: $(Build.QueuedBy)\n"}}
	p := run(`variables:
  TEXT: $(Build.SourceVersionMessage)
  MODE: fast
stages:
- stage: s
  variables:
  - group: acme-shared
  - name: MODE
    value: slow
  - template: t/vars.yml
  jobs:
  - job: a
    variables: {TEXT: fixed}
    steps:
    - script: x
  - job: b
    steps:
    - script: y
`, m)
	jobs := nodesOf(p, model.KindCIJob)
	if len(jobs) != 2 || len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 {
		t.Fatalf("jobs %d, diagnostics %v, unparsed %v", len(jobs), p.Diagnostics, p.Unparsed)
	}
	diff(t, "job a", at(jobs[0], "reachable_variables", "env"), `{"FROM_TEMPLATE":"$(Build.QueuedBy)","MODE":"slow","TEXT":"fixed"}`)
	diff(t, "job b", at(jobs[1], "reachable_variables", "env"), `{"FROM_TEMPLATE":"$(Build.QueuedBy)","MODE":"slow","TEXT":"$(Build.SourceVersionMessage)"}`)
	diff(t, "job b vars", at(jobs[1], "reachable_variables", "vars"), `["FROM_TEMPLATE","MODE","TEXT"]`)
	diff(t, "job b groups", at(jobs[1], "reachable_variables", "groups"), `["acme-shared"]`)
	v, _ := model.NewMap(jobs[0].Fields, model.Loc{}).Get("reachable_variables")
	env, _ := v.Get("env")
	text, _ := env.Get("TEXT")
	if text.Loc().Line != 13 {
		t.Errorf("value location line %d, want 13", text.Loc().Line)
	}
}

// Values read from a template file name that file; a later entry of the same
// name names its own file. Without variable templates the field is absent.
func TestReachableVariableValueFiles(t *testing.T) {
	t.Parallel()
	m := &memFiles{files: map[string]string{"t/vars.yml": "variables:\n  A: x\n  B: y\n"}}
	p := run("variables:\n- name: FIRST\n  value: z\n- template: t/vars.yml\n- name: B\n  value: z\nsteps:\n- script: x\n", m)
	diff(t, "env_files", at(first(t, p, model.KindCIJob), "reachable_variables", "env_files"), `{"A":"t/vars.yml","B":"azure-pipelines.yml"}`)
	p = run("variables:\n  A: x\nsteps:\n- script: x\n", nil)
	diff(t, "no template", at(first(t, p, model.KindCIJob), "reachable_variables", "env_files"), "<missing>")
}

// A credential-shaped variable value is redacted in the model.
func TestReachableVariableValuesAreRedacted(t *testing.T) {
	t.Parallel()
	// Assembled so that no credential-shaped literal is in the source.
	token := "ghp_" + strings.Repeat("aB3dE6gH", 5)[:36]
	p := run("variables:\n  DEPLOY_TOKEN: "+token+"\nsteps:\n- script: x\n", nil)
	job := first(t, p, model.KindCIJob)
	got := at(job, "reachable_variables", "env")
	if strings.Contains(got, token) || !strings.Contains(got, "DEPLOY_TOKEN") {
		t.Errorf("env %s: want the key with a redacted value", got)
	}
}

// A variables: value that is not a scalar leaves the job's values Unknown,
// never an empty map that a rule would read as "no variable".
func TestReachableVariableValuesUnknown(t *testing.T) {
	t.Parallel()
	p := run("variables:\n  TEXT: {nested: 1}\nsteps:\n- script: x\n", nil)
	job := first(t, p, model.KindCIJob)
	diff(t, "env", at(job, "reachable_variables", "env", "TEXT"), "<unknown:input_unparsed>")
}

// The names of webhook resources are kept with the ResourceTrigger: their
// parameters are the sender's text, unlike runtime parameters.
func TestWebhookNames(t *testing.T) {
	t.Parallel()
	p := run("resources:\n  webhooks:\n  - webhook: issueHook\n    connection: acme\n  - webhook: other\n    connection: acme\nsteps:\n- script: x\n", nil)
	pipe := first(t, p, model.KindCIPipeline)
	diff(t, "triggers", triggers(pipe), []string{"IndividualCI:trusted", "PullRequest:fork", "ResourceTrigger:unknown"})
	diff(t, "webhooks", at(pipe, "triggers", "2", "webhooks"), `["issueHook","other"]`)
	diff(t, "job webhooks", at(first(t, p, model.KindCIJob), "triggers", "2", "webhooks"), `["issueHook","other"]`)
	p = run("resources:\n  pipelines:\n  - pipeline: up\n    source: up\n    trigger: true\nsteps:\n- script: x\n", nil)
	diff(t, "no webhooks", at(first(t, p, model.KindCIPipeline), "triggers", "2", "webhooks"), "<missing>")
}

// A conditional entry of a list-form variables: value hides the entries it
// holds: the job's values carry it as Unknown, as in the mapping form, and a
// list element of no known shape marks the pipeline unparsed; neither is
// dropped silently. vars and groups stay as before.
func TestReachableVariableValuesListConditional(t *testing.T) {
	t.Parallel()
	p := run("variables:\n- name: MODE\n  value: fast\n- ${{ if eq(1, 1) }}:\n  - name: TEXT\n    value: $(Build.SourceVersionMessage)\nsteps:\n- script: x\n", nil)
	job := first(t, p, model.KindCIJob)
	diff(t, "env", at(job, "reachable_variables", "env", "${{ if eq(1, 1) }}"), "<unknown:input_unparsed>")
	diff(t, "env MODE", at(job, "reachable_variables", "env", "MODE"), `"fast"`)
	diff(t, "vars", at(job, "reachable_variables", "vars"), `["MODE"]`)
	if len(p.Unparsed) != 0 {
		t.Errorf("unparsed %v, want none", p.Unparsed)
	}
	p = run("variables:\n- name: MODE\n  value: fast\n- just text\nsteps:\n- script: x\n", nil)
	if len(p.Unparsed) != 1 {
		t.Errorf("unparsed %v, want the pipeline marked incomplete", p.Unparsed)
	}
}

// A named list entry may keep its value under compile-time conditions. The
// conditions are not evaluated: each is Unknown beside the entry, so that the
// absent value is not read as an empty one.
func TestReachableVariableValuesConditionalValue(t *testing.T) {
	t.Parallel()
	p := run("variables:\n- name: TEXT\n  ${{ if eq(1, 1) }}:\n    value: $(Build.SourceVersionMessage)\n  ${{ else }}:\n    value: fixed\n- name: MODE\n  value: fast\nsteps:\n- script: x\n", nil)
	job := first(t, p, model.KindCIJob)
	diff(t, "if", at(job, "reachable_variables", "env", "${{ if eq(1, 1) }}"), "<unknown:input_unparsed>")
	diff(t, "else", at(job, "reachable_variables", "env", "${{ else }}"), "<unknown:input_unparsed>")
	diff(t, "env MODE", at(job, "reachable_variables", "env", "MODE"), `"fast"`)
	diff(t, "vars", at(job, "reachable_variables", "vars"), `["MODE","TEXT"]`)
}
