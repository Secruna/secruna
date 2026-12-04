// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

func TestGHAExposure(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	if err := d.CheckParams(map[string]any{"unknown": true}, rules.DataLists{}); err == nil {
		t.Fatal("accepted unknown parameter")
	}
	for _, tc := range []struct {
		name, job, trigger, defaults, gate string
		hits, unassessed                   int
	}{
		{"action", "permissions: {contents: write}\n    steps: [{uses: anthropics/claude-code-action@v1}]", "issue_comment", "", "action_default", 1, 0},
		{"cli", "permissions: write-all\n    steps: [{run: claude -p audit}]", "issue_comment", "", "none", 1, 0},
		{"unknown", "steps: [{run: claude -p audit}]", "issue_comment", "", "none", 1, 0},
		{"default read", "steps: [{run: claude -p audit}]", "issue_comment", "read", "", 0, 0},
		{"workflow if", "if: github.actor == 'Alice'\n    steps: [{run: claude -p audit}]", "issue_comment", "write", "workflow_if", 1, 0},
		{"widened", "steps: [{uses: anthropics/claude-code-action@v1, with: {allowed_non_write_users: '*'}}]", "issue_comment", "write", "widened", 1, 0},
		{"push", "steps: [{run: claude -p audit}]", "push", "write", "", 0, 0},
		{"missing trigger", "steps: [{run: claude -p audit}]", "", "write", "", 0, 1},
		{"missing steps", "permissions: write-all", "issue_comment", "", "", 0, 0},
		{"bad steps", "steps: invalid", "issue_comment", "", "", 0, 1},
		{"inherit", "permissions: {}\n    secrets: inherit\n    steps: [{run: claude -p audit}]", "issue_comment", "", "none", 1, 0},
		{"credential only", "permissions: {}\n    steps: [{uses: anthropics/claude-code-action@v1, with: {anthropic_api_key: '${{ secrets.MODEL_KEY }}'}}]", "issue_comment", "", "", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "jobs:\n  audit:\n    " + tc.job + "\n"
			if tc.trigger != "" {
				src = "on: " + tc.trigger + "\n" + src
			}
			p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Client: "github-actions", Scope: model.ScopeProject, Data: []byte(src)}, parse.StepInput{GHA: parse.GHAConfig{DefaultWorkflowPermissions: tc.defaults}})
			in := rules.DetectInput{Nodes: model.NewIndex(p.Nodes...)}
			out := dettest.Run(t, d, in)
			if len(out.Hits) != tc.hits || len(out.Unassessed) != tc.unassessed {
				t.Fatalf("hits=%d unassessed=%d; want %d, %d", len(out.Hits), len(out.Unassessed), tc.hits, tc.unassessed)
			}
			if tc.hits == 0 {
				return
			}
			gate, _ := out.Hits[0].Evidence["gate"].Str()
			if diff := cmp.Diff(tc.gate, gate); diff != "" {
				t.Fatal(diff)
			}
			if tc.name == "unknown" {
				text, _ := out.Hits[0].Evidence["permissions"].Str()
				if text != "unknown (repository default)" || out.Hits[0].Confidence != "medium" {
					t.Fatal("unknown permissions lost")
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.Detect(ctx, rules.DetectInput{Nodes: model.NewIndex()}); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestGHAExposureFixturesDeterministic(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	paths, err := filepath.Glob(filepath.Join(rulesDir, "SCN-601.tests", "*", "tree", "dot-github", "workflows", "audit.yml"))
	if err != nil || len(paths) < 6 {
		t.Fatal("missing fixtures", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Data: data}, parse.StepInput{})
		out := dettest.Run(t, d, rules.DetectInput{Nodes: model.NewIndex(p.Nodes...)})
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "{{secret:") {
			t.Fatal("raw value in evidence")
		}
	}
}

func TestGHAExposureUnparsedKinds(t *testing.T) {
	r := &rules.Rule{ID: "SCN-601", Version: 1, Match: rules.Match{Detector: "gha_agent_exposure"}}
	for _, kind := range []string{"workflow", "job", "step", parse.KindMCPServer} {
		t.Run(kind, func(t *testing.T) {
			path := ".github/workflows/audit.yml"
			want := rules.Result{Outcome: rules.OutcomeNotAssessed, NotAssessed: []rules.NotAssessed{{Path: path, Reason: "input_unparsed"}}}
			if kind == parse.KindMCPServer {
				path = ".mcp.json"
				want = rules.Result{Outcome: rules.OutcomeNoMatch}
			}
			got := rules.EvaluateContext(t.Context(), r, rules.Unit{Unparsed: []rules.UnparsedFile{{Path: path, Kinds: []string{kind}}}})
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}
