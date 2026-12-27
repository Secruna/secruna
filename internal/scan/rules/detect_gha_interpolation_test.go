// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

func interpolationInput(t *testing.T, event, env, steps string) rules.DetectInput {
	t.Helper()
	return interpolationInputs(t, nil, "on: "+event+"\n"+env+"jobs:\n  review:\n    steps:\n"+steps)
}

// interpolationInputs models each document as one workflow file of the unit;
// files are the local actions and reusable workflows it can read.
func interpolationInputs(t *testing.T, files map[string]string, docs ...string) rules.DetectInput {
	t.Helper()
	read := func(path string, _ int64) ([]byte, error) {
		if s, ok := files[path]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
	var nodes []model.Node
	for i, doc := range docs {
		path := ".github/workflows/agent.yml"
		if i > 0 {
			path = fmt.Sprintf(".github/workflows/agent-%d.yml", i)
		}
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "u"}, parse.FileInput{Path: path, Client: "github-actions", Scope: model.ScopeProject, Data: []byte(doc)}, parse.StepInput{ReadFile: read})
		if len(p.Unparsed) > 0 {
			t.Fatalf("fixture unparsed: %+v", p.Unparsed)
		}
		nodes = append(nodes, p.Nodes...)
	}
	return rules.DetectInput{Unit: "u", Nodes: model.NewIndex(nodes...), Lists: rules.BuiltinLists()}
}

func interpolationHits(out rules.DetectOutput) []interpolationHit {
	var got []interpolationHit
	for _, h := range out.Hits {
		str := func(k string) string { s, _ := h.Evidence[k].Str(); return s }
		via, _ := h.Evidence["via_env"].Bool()
		pr, _ := h.Evidence["pr_only"].Bool()
		got = append(got, interpolationHit{str("expression"), str("context"), str("field"), str("sink"), via, pr})
	}
	return got
}

type interpolationHit struct {
	expression, context, field, sink string
	via, pr                          bool
}

func TestGHAInterpolation(t *testing.T) {
	const body = "${{ github.event.issue.body }}"
	const ctxBody = "github.event.issue.body"
	const action = "      - uses: openai/codex-action@v1\n"
	hit := func(field, sink string, via, pr bool) []interpolationHit {
		return []interpolationHit{{ctxBody, ctxBody, field, sink, via, pr}}
	}
	for _, tc := range []struct {
		name, event, env, steps string
		want                    []interpolationHit
	}{
		{"issue prompt", "issues", "", action + "        with: {prompt: 'Review: " + body + "'}\n", hit("with.prompt", "prompt", false, false)},
		{"prompt file", "issues", "", action + "        with: {prompt-file: '" + body + "'}\n", hit("with.prompt-file", "prompt", false, false)},
		{"claude args", "issues", "", action + "        with: {claude_args: '" + body + "'}\n", hit("with.claude_args", "args", false, false)},
		{"codex args", "issues", "", action + "        with: {codex-args: '" + body + "'}\n", hit("with.codex-args", "args", false, false)},
		{"settings pr", "pull_request", "", action + "        with: {settings: '" + body + "'}\n", hit("with.settings", "args", false, true)},
		{"mixed triggers", "[pull_request, issues]", "", action + "        with: {prompt: '" + body + "'}\n", hit("with.prompt", "prompt", false, false)},
		{"input case", "issues", "", action + "        with: {Prompt: '" + body + "'}\n", hit("with.prompt", "prompt", false, false)},
		{"other run", "issues", "", "      - run: echo '" + body + "'\n" + action, hit("run", "run", false, false)},
		{"cli prompt", "issues", "", "      - run: claude -p '" + body + "'\n", hit("run", "prompt", false, false)},
		{"step env", "issues", "", "      - run: claude -p \"$BODY\"\n        env: {BODY: '" + body + "'}\n", hit("run", "prompt", true, false)},
		{"env braces", "issues", "", "      - run: claude -p \"${BODY}\"\n        env: {BODY: '" + body + "'}\n", hit("run", "prompt", true, false)},
		{"env expression", "issues", "", "      - run: claude -p \"${{ env.BODY }}\"\n        env: {BODY: '" + body + "'}\n", hit("run", "prompt", true, false)},
		{"env context upper", "issues", "", "      - run: claude -p \"${{ ENV.BODY }}\"\n        env: {BODY: '" + body + "'}\n", hit("run", "prompt", true, false)},
		{"env uppercase context", "issues", "env: {BODY: '${{ GITHUB.EVENT.ISSUE.BODY }}'}\n", action + "        with: {prompt: '${{ env.BODY }}'}\n", []interpolationHit{{"GITHUB.EVENT.ISSUE.BODY", ctxBody, "with.prompt", "prompt", true, false}}},
		{"workflow env", "issues", "env: {BODY: '" + body + "'}\n", action + "        with: {prompt: '${{ env.BODY }}'}\n", hit("with.prompt", "prompt", true, false)},
		{"shell case kept", "issues", "env: {BODY: '" + body + "'}\n", "      - run: claude -p \"$BODY\"\n        env: {body: fixed}\n", hit("run", "prompt", true, false)},
		{"direct and env", "issues", "", "      - run: claude -p \"${{ github.event.issue.title }} $BODY\"\n        env: {BODY: '" + body + "'}\n", []interpolationHit{
			{ctxBody, ctxBody, "run", "prompt", true, false},
			{"github.event.issue.title", "github.event.issue.title", "run", "prompt", false, false},
		}},
		{"same context direct and env", "issues", "", "      - run: claude -p \"" + body + " $BODY\"\n        env: {BODY: '" + body + "'}\n", hit("run", "prompt", false, false)},
		{"trusted", "workflow_dispatch", "", action + "        with: {prompt: '" + body + "'}\n", nil},
		{"trusted sha", "issues", "", action + "        with: {prompt: '${{ github.sha }}'}\n", nil},
		{"no agent", "issues", "", "      - run: echo '" + body + "'\n", nil},
		{"env override", "issues", "env: {BODY: '" + body + "'}\n", "      - run: claude -p \"${BODY}\"\n        env: {BODY: fixed}\n", nil},
		{"shell case differs", "issues", "env: {BODY: '" + body + "'}\n", "      - run: claude -p \"$body\"\n", nil},
		{"runner variables", "issues", "", "      - run: claude -p \"$HOME\" > \"$GITHUB_OUTPUT\" && echo ${RUNNER_TEMP} $env:CI\n", nil},
		{"other input", "issues", "", action + "        with: {model: '" + body + "'}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, tc.event, tc.env, tc.steps))
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed=%v", out.Unassessed)
			}
			got := interpolationHits(out)
			for _, h := range out.Hits {
				if h.Location.Line == 0 || !strings.HasPrefix(h.Location.Pointer, "/jobs/review/steps/") {
					t.Errorf("location=%+v", h.Location)
				}
			}
			if d := cmp.Diff(tc.want, got, cmp.AllowUnexported(interpolationHit{})); d != "" {
				t.Error(d)
			}
		})
	}
}

// TestGHAInterpolationLists proves the detector reads its lists from
// DetectInput.Lists, refuses to run without them, and treats an expression
// the producer marked untrusted but the detector cannot attribute as not
// assessed instead of clean.
func TestGHAInterpolationLists(t *testing.T) {
	d := rules.GHAInterpolation{}
	for _, lists := range []rules.DataLists{{}, rules.NewDataLists(map[string][]string{"gha_untrusted_contexts": {"github.head_ref"}}), rules.NewDataLists(map[string][]string{"gha_agent_clis": {"claude"}})} {
		if d.CheckParams(nil, lists) == nil {
			t.Errorf("accepted lists %v", lists.Names())
		}
	}
	if err := d.CheckParams(nil, rules.BuiltinLists()); err != nil {
		t.Fatal(err)
	}
	steps := "      - uses: openai/codex-action@v1\n        with: {prompt: '${{ github.event.issue.body }}'}\n"
	in := interpolationInput(t, "issues", "", steps)
	in.Lists = rules.DataLists{}
	if _, err := d.Detect(t.Context(), in); err == nil {
		t.Error("ran without lists")
	}
	in.Lists = rules.NewDataLists(map[string][]string{
		"gha_untrusted_contexts": {"github.head_ref"},
		"gha_agent_clis":         rules.BuiltinListValues("gha_agent_clis"),
	})
	out := dettest.Run(t, d, in)
	if len(out.Hits) != 0 || len(out.Unassessed) != 1 {
		t.Fatalf("producer-untrusted expression: %+v", out)
	}
}

func TestGHAInterpolationUnknown(t *testing.T) {
	for _, tc := range []struct{ name, event, steps string }{
		{"triggers", "null", "      - uses: openai/codex-action@v1\n"},
		{"unknown event", "future_event", "      - uses: openai/codex-action@v1\n"},
		{"expression", "issues", "      - uses: openai/codex-action@v1\n        with: {prompt: '${{ github.event.'}\n"},
		{"agent", "issues", "      - uses: ./missing\n"},
		{"env limit", "issues", "      - run: claude -p \"$BODY\"\n        env: {BODY: '" + strings.Repeat("a", (64<<10)+1) + "'}\n"},
		{"env malformed", "issues", "      - run: claude -p \"$BODY\"\n        env: {BODY: '${{ github.sha. }}'}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, tc.event, "", tc.steps))
			if len(out.Unassessed) == 0 || len(out.Hits) != 0 {
				t.Fatalf("result=%+v", out)
			}
		})
	}
	d := rules.GHAInterpolation{}
	if d.Name() != "gha_untrusted_interpolation" || d.Version() != 2 {
		t.Fatal("detector contract")
	}
	if d.CheckParams(map[string]any{"unexpected": true}, rules.DataLists{}) == nil {
		t.Fatal("accepted params")
	}
}

func TestGHAInterpolationPipeline(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, p := range plans {
		if p.Rule.ID == "SCN-604" {
			rule = p.Rule
		}
	}
	if rule == nil {
		t.Fatal("SCN-604 missing")
	}
	steps := "      - uses: openai/codex-action@v1\n        with: {prompt: '${{ github.event.issue.body }}'}\n"
	in := interpolationInput(t, "issues", "", steps)
	runner, err := rules.NewRunner(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	out, err := runner.Run(t.Context(), []rules.RunUnit{{ID: "u", Unit: rules.Unit{Nodes: in.Nodes.Nodes()}}})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, h := range out.Hits {
		if h.Rule == "SCN-604" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("runner hits=%d", count)
	}
	repo := t.TempDir()
	for _, dir := range []string{".git", ".github/workflows"} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(repo, ".github/workflows/agent.yml")
	for _, tc := range []struct{ event, severity string }{{"issues", "high"}, {"pull_request", "medium"}, {"workflow_dispatch", ""}} {
		if err := os.WriteFile(path, []byte("on: "+tc.event+"\njobs:\n  review:\n    steps:\n"+steps), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Rules: []*rules.Rule{rule}})
		if err != nil || len(res.NotAssessed) != 0 {
			t.Fatalf("scan: %+v %v", res, err)
		}
		want := 1
		if tc.severity == "" {
			want = 0
		}
		if len(res.Findings) != want {
			t.Fatalf("scan findings=%d want %d", len(res.Findings), want)
		}
		if want == 1 && res.Findings[0].Severity != tc.severity {
			t.Fatalf("severity=%s", res.Findings[0].Severity)
		}
	}
}

func TestGHAInterpolationUnknownValue(t *testing.T) {
	in := interpolationInput(t, "issues", "", "      - uses: openai/codex-action@v1\n        with: {prompt: fixed}\n")
	nodes := in.Nodes.Nodes()
	for i, n := range nodes {
		if n.Kind != "step" {
			continue
		}
		for j, f := range n.Fields {
			if f.Key == "with" {
				nodes[i].Fields[j].Value = model.NewMap([]model.Member{{Key: "prompt", Value: model.NewUnknown("input_unparsed", model.Loc{})}}, model.Loc{})
			}
		}
	}
	in.Nodes = model.NewIndex(nodes...)
	out := dettest.Run(t, rules.GHAInterpolation{}, in)
	if len(out.Hits) != 0 || len(out.Unassessed) != 1 {
		t.Fatalf("unknown prompt: %+v", out)
	}
}

func TestGHAInterpolationRuleSuite(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set {
		if r.ID != "SCN-604" {
			continue
		}
		if len(r.Tests) < 6 {
			t.Fatal("fewer than six rule cases")
		}
		for _, tc := range r.Tests {
			t.Run(tc.Case, func(t *testing.T) {
				if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase("../../../rules", r, tc), t.TempDir()); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join("../../../rules/SCN-604.tests", tc.Case, "tree/dot-github/workflows/agent.yml"))
				if err != nil {
					t.Fatal(err)
				}
				p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "u"}, parse.FileInput{Path: ".github/workflows/agent.yml", Client: "github-actions", Data: data}, parse.StepInput{})
				if len(p.Unparsed) != 0 {
					t.Fatal(p.Unparsed)
				}
				dettest.Run(t, rules.GHAInterpolation{}, rules.DetectInput{Unit: "u", Nodes: model.NewIndex(p.Nodes...), Lists: rules.BuiltinLists()})
			})
		}
		return
	}
	t.Fatal("SCN-604 missing")
}
