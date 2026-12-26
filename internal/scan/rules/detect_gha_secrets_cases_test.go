// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// ghaStepHit is an expected hit of the agent step of
// TestGHASecretExposureExpressions: the pointer below the step, the
// comma-separated secret names and pat_suspected.
type ghaStepHit struct {
	pointer, names string
	pat            bool
}

// json is the complete hit as JSON, for the step node at position subject.
func (h ghaStepHit) json(t *testing.T, subject int) string {
	t.Helper()
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	var names []model.Value
	for _, n := range strings.Split(h.names, ",") {
		names = append(names, str(n))
	}
	confidence := ""
	if h.pat {
		confidence = "low"
	}
	return hitJSON(t, rules.DetectHit{
		Subject:  subject,
		Location: rules.Location{Path: ".github/workflows/ci.yml", Line: 6, Pointer: "/jobs/agent/steps/0/" + h.pointer},
		Evidence: map[string]model.Value{
			"workflow":      str(".github/workflows/ci.yml"),
			"job":           str("agent"),
			"level":         str("step"),
			"secret_names":  model.NewList(names, model.Loc{}),
			"pat_suspected": model.NewBool(h.pat, model.Loc{}),
		},
		Confidence: confidence,
	})
}

func hitJSON(t *testing.T, h rules.DetectHit) string {
	t.Helper()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestGHASecretExposureMappedSecrets: secrets that a caller maps one by one
// to a local reusable workflow are reported with the caller's name where they
// reach the agent step, and with the called workflow's name in its own file.
// A mapping that reaches only the credential input, another step or nothing
// is no exposure.
func TestGHASecretExposureMappedSecrets(t *testing.T) {
	files := map[string]string{
		".github/workflows/called.yml": `on: workflow_call
jobs:
  review:
    env: {A: "${{ secrets.job_token }}"}
    steps:
      - run: echo acme
        env: {B: "${{ secrets.build_token }}"}
      - uses: anthropics/claude-code-action@v1
        env: {C: "${{ secrets.step_token }}"}
        with: {github_token: "${{ secrets.gh }}", anthropic_api_key: "${{ secrets.model }}"}
`,
		".github/workflows/caller.yml": `on: push
jobs:
  call:
    uses: ./.github/workflows/called.yml
    secrets:
      job_token: ${{ secrets.DEPLOY_KEY }}
      build_token: ${{ secrets.BUILD_TOKEN }}
      step_token: ${{ secrets.NPM_TOKEN }}
      gh: ${{ secrets.BOT_PAT }}
      model: ${{ secrets.ANTHROPIC_API_KEY }}
      unused: ${{ secrets.UNUSED_TOKEN }}
`,
	}
	read := func(name string, _ int64) ([]byte, error) { return []byte(files[name]), nil }
	out := dettest.Run(t, rules.GHASecretExposure{}, ghaFilesInput(t, files, read))
	var got []string
	for _, h := range out.Hits {
		got = append(got, filepath.Base(h.Location.Path)+":"+strconv.Itoa(h.Location.Line)+" "+h.Location.Pointer+" "+hitSummary(h))
	}
	want := []string{
		"called.yml:4 /jobs/review/env job|job_token|false|high",
		"called.yml:9 /jobs/review/steps/1/env step|step_token|false|high",
		"called.yml:10 /jobs/review/steps/1/with step|gh|false|high",
		// The step also sees the env of the called job, so DEPLOY_KEY reaches it.
		"caller.yml:4 /jobs/call/steps/1/env step|DEPLOY_KEY,NPM_TOKEN|false|high",
		"caller.yml:4 /jobs/call/steps/1/with/github_token step|BOT_PAT|true|low",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hits (-want +got): %s", diff)
	}
	if len(out.Unassessed) != 0 {
		t.Errorf("unassessed: %+v", out.Unassessed)
	}
}

// TestGHASecretExposureDamagedExpression cuts an expression at every byte and
// drops every byte of it. A cut expression is never closed, so it is always
// unassessed; whatever the damage, evidence holds only secret names or "*",
// never the text around them.
func TestGHASecretExposureDamagedExpression(t *testing.T) {
	const expr = `${{ format('a }} b ''q''', secrets.NPM_TOKEN, secrets['DEPLOY_KEY'], toJSON(secrets)) }}`
	name := regexp.MustCompile(`^(\*|[A-Za-z_][A-Za-z0-9_-]*)$`)
	run := func(s string) rules.DetectOutput {
		source := "on: push\njobs:\n  agent:\n    env: {TOKEN: " + strconv.Quote(s) + "}\n    steps:\n      - run: codex exec acme\n"
		out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
		for _, h := range out.Hits {
			for _, v := range h.Evidence["secret_names"].Items() {
				if n, _ := v.Str(); !name.MatchString(n) {
					t.Errorf("%q: evidence holds %q", s, n)
				}
			}
		}
		return out
	}
	whole := run(expr)
	if len(whole.Hits) != 1 || hitSummary(whole.Hits[0]) != "job|*,DEPLOY_KEY,NPM_TOKEN|false|high" || len(whole.Unassessed) != 0 {
		t.Fatalf("whole expression: %+v", whole)
	}
	for i := range len(expr) {
		if cut := run(expr[:i]); i >= len("${{") && (len(cut.Unassessed) != 1 || len(cut.Hits) != 0) {
			t.Errorf("cut at %d: %+v", i, cut)
		}
		run(expr[:i] + expr[i+1:])
	}
}

// ghaManyJobs is a workflow of n agent jobs, each with one secret in the job
// env and one in the env of the agent step.
func ghaManyJobs(n int) string {
	var b strings.Builder
	b.WriteString("on: push\njobs:\n")
	for i := range n {
		id := strconv.Itoa(i)
		b.WriteString("  job" + id + ":\n    env: {A: '${{ secrets.JOB_" + id + " }}'}\n    steps:\n" +
			"      - run: codex exec acme\n        env: {B: '${{ secrets.STEP_" + id + " }}'}\n")
	}
	return b.String()
}

// TestGHASecretExposureManyJobs: the secrets of one job are never reported
// for another, and the hits are in file order.
func TestGHASecretExposureManyJobs(t *testing.T) {
	const jobs = 200
	out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, ghaManyJobs(jobs), nil))
	var got, want []string
	for _, h := range out.Hits {
		job, _ := h.Evidence["job"].Str()
		got = append(got, job+" "+hitSummary(h))
	}
	for i := range jobs {
		id := strconv.Itoa(i)
		want = append(want, "job"+id+" job|JOB_"+id+"|false|high", "job"+id+" step|STEP_"+id+"|false|high")
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hits (-want +got): %s", diff)
	}
	if len(out.Unassessed) != 0 {
		t.Errorf("unassessed: %+v", out.Unassessed)
	}
}

func BenchmarkGHASecretExposure(b *testing.B) {
	in := ghaSecretsInput(b, ghaManyJobs(200), nil)
	for b.Loop() {
		if _, err := (rules.GHASecretExposure{}).Detect(b.Context(), in); err != nil {
			b.Fatal(err)
		}
	}
}
