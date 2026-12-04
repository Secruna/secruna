// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

func TestCIWorkflowMapping(t *testing.T) {
	const workflow = `on: [pull_request, pull_request_target, push, workflow_call, unexpected]
env: {SHARED: common}
permissions: {contents: read}
jobs:
  agent:
    runs-on: ubuntu-latest
    env: {LOCAL: '${{ vars.MODE }}'}
    container: {image: 'acme/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}
    steps:
      - uses: openai/codex-action@v1
        with: {openai-api-key: '${{ secrets.MODEL_KEY }}'}
      - uses: acme/action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: codex exec '${{ secrets.EXTRA }}'
  reusable:
    uses: acme/repo/.github/workflows/ci.yml@v2
    secrets: inherit
`
	p := stepNodes(t, workflowPath, workflow, nil)
	for kind, count := range map[string]int{model.KindCIPipeline: 1, model.KindCIJob: 2, model.KindCIStep: 3} {
		ns := nodesOf(p, kind)
		if len(ns) != count {
			t.Fatalf("%s count = %d, want %d", kind, len(ns), count)
		}
		for _, n := range ns {
			if n.File != workflowPath {
				t.Fatal("source file lost")
			}
			ciWant(t, n, "/platform", `"github-actions"`)
			if v, _ := nodeField(n, "position").Get("line"); v.Kind() != model.KindInt {
				t.Fatal("missing position")
			}
		}
	}
	pipeline := nodesOf(p, model.KindCIPipeline)[0]
	ciWant(t, pipeline, "/position/line", "1")
	ciWant(t, nodesOf(p, model.KindCIStep)[0], "/position/line", "10")
	ciWant(t, nodesOf(p, model.KindCIStep)[0], "/position/column", "9")
	for i, want := range []string{`"fork"`, `"untrusted_contributor"`, `"trusted"`, "unknown", "unknown"} {
		got, _ := nodeField(pipeline, "triggers").Items()[i].Get("trust")
		if show(got) != want {
			t.Errorf("trigger %d = %s, want %s", i, show(got), want)
		}
	}
	job := nodesOf(p, model.KindCIJob)[0]
	ciWant(t, job, "/token_scope/contents", `"read"`)
	ciWant(t, job, "/reachable_secrets", `["EXTRA","MODEL_KEY"]`)
	ciWant(t, job, "/reachable_variables/env/SHARED", `"common"`)
	ciWant(t, job, "/reachable_variables/vars", `["MODE"]`)
	ciWant(t, job, "/agent_steps", `[0,2]`)
	ciWant(t, job, "/external_references/0/pin", `"digest"`)
	ciWant(t, job, "/image", `"acme/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`)
	for i, pin := range []string{`"exact_version"`, `"commit"`} {
		ciWant(t, nodesOf(p, model.KindCIStep)[i], "/external_references/0/pin", pin)
		ciWant(t, nodesOf(p, model.KindCIStep)[i], "/external_references/0/resolved", "false")
	}
	reusable := nodesOf(p, model.KindCIJob)[1]
	ciWant(t, reusable, "/external_references/0/kind", `"template"`)
	ciWant(t, reusable, "/agent_steps", "unknown")
	ciWant(t, reusable, "/reachable_secrets", `["*"]`)
}

func TestCIUnknownMapping(t *testing.T) {
	for _, wf := range []string{"jobs: {test: {steps: bad}}", "on: [push, 3]\njobs: {test: {steps: []}}"} {
		p := stepNodes(t, workflowPath, wf, nil)
		ciWant(t, nodesOf(p, model.KindCIPipeline)[0], "/triggers", "unknown")
		ciWant(t, nodesOf(p, model.KindCIJob)[0], "/token_scope", "unknown")
	}
	p := stepNodes(t, workflowPath, "on: [\n", nil)
	for _, kind := range []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep} {
		found := false
		for _, u := range p.Unparsed {
			for _, k := range u.Kinds {
				found = found || k == kind
			}
		}
		if !found {
			t.Errorf("missing unparsed kind %s", kind)
		}
	}
}

func ciWant(t *testing.T, n model.Node, pointer, want string) {
	t.Helper()
	r, err := n.Resolve(pointer)
	if want == "unknown" && r.Status() == model.StatusUnknown {
		return
	}
	if err != nil || len(r.Hits) != 1 {
		t.Fatalf("%s: %v (%v)", pointer, r, err)
	}
	if got := show(r.Hits[0].Value); got != want {
		t.Errorf("%s: got %s, want %s", pointer, got, want)
	}
}

func TestCIUnknownReferences(t *testing.T) {
	for _, tc := range []struct{ uses, pin string }{
		{"acme/action@main", `"none"`},
		{"acme/action", `"none"`},
		{"acme/action@custom-tag", "unknown"},
		{"${{ inputs.action }}", "unknown"},
		{"docker://acme/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", `"digest"`},
		{"docker://acme/image:v1", `"exact_version"`},
	} {
		t.Run(tc.uses, func(t *testing.T) {
			p := stepNodes(t, workflowPath, "on: push\njobs:\n  test:\n    steps:\n      - uses: '"+tc.uses+"'\n", nil)
			ciWant(t, nodesOf(p, model.KindCIStep)[0], "/external_references/0/pin", tc.pin)
		})
	}
	p := stepNodes(t, workflowPath, "on: {push: 3}\nenv: '${{ vars }}'\njobs:\n  test:\n    steps: []\n", nil)
	ciWant(t, nodesOf(p, model.KindCIPipeline)[0], "/triggers", "unknown")
	ciWant(t, nodesOf(p, model.KindCIJob)[0], "/reachable_variables/env", "unknown")
}

func TestCIAgentCatalogue(t *testing.T) {
	for _, step := range []string{
		"uses: anthropics/claude-code-action@v1", "uses: anthropics/claude-code-base-action@v1",
		"uses: anthropics/claude-code-security-review@v1", "uses: google-github-actions/run-gemini-cli@v1",
		"uses: openai/codex-action@v1", "run: claude -p acme", "run: gemini -p acme",
		"run: codex exec acme", "run: cursor-agent -p acme", "run: copilot -p acme",
		"run: q chat acme", "run: aider --message acme", "run: opencode run acme", "run: amp -x acme",
	} {
		t.Run(step, func(t *testing.T) {
			p := stepNodes(t, workflowPath, "on: push\njobs:\n  test:\n    steps:\n      - "+step+"\n", nil)
			ciWant(t, nodesOf(p, model.KindCIStep)[0], "/is_agent", "true")
			ciWant(t, nodesOf(p, model.KindCIJob)[0], "/agent_steps", "[0]")
		})
	}
}
