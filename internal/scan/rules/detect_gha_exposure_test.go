// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

// TestGHAExposurePermissionEvidence: an Unknown permission is never reported
// as false, and the known permissions stay in the evidence when only one scope
// is Unknown.
func TestGHAExposurePermissionEvidence(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	const unknownText = "unknown (repository default)"
	for _, tc := range []struct {
		name, permissions, confidence string
		idToken                       string // true, false or unknown
		contents                      string // the level in the evidence; "" when the text is unknownText
	}{
		{"not declared", "", "medium", "unknown", ""},
		{"declared without id-token", "permissions: {contents: write}", "", "false", "write"},
		{"id-token write", "permissions: {contents: read, id-token: write}", "", "true", "read"},
		{"id-token read", "permissions: {contents: write, id-token: read}", "", "false", "write"},
		{"one scope unknown", "permissions: {contents: read, issues: maybe}", "medium", "false", "read"},
		{"id-token unknown", "permissions: {contents: read, id-token: maybe}", "medium", "unknown", "read"},
		{"id-token unknown beside a write", "permissions: {contents: write, id-token: maybe}", "", "unknown", "write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "on: issue_comment\njobs:\n  audit:\n    " + tc.permissions + "\n    steps: [{run: claude -p audit}]\n"
			p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Data: []byte(src)}, parse.StepInput{})
			out := dettest.Run(t, d, rules.DetectInput{Nodes: model.NewIndex(p.Nodes...)})
			if len(out.Hits) != 1 {
				t.Fatalf("hits = %d, want 1", len(out.Hits))
			}
			h := out.Hits[0]
			if h.Confidence != tc.confidence {
				t.Errorf("confidence = %q, want %q", h.Confidence, tc.confidence)
			}
			idToken := "unknown"
			if b, known := h.Evidence["id_token_write"].Bool(); known {
				idToken = strconv.FormatBool(b)
			}
			if idToken != tc.idToken {
				t.Errorf("id_token_write = %s, want %s", idToken, tc.idToken)
			}
			if tc.contents == "" {
				if text, _ := h.Evidence["permissions"].Str(); text != unknownText {
					t.Errorf("permissions = %q, want %q", text, unknownText)
				}
				return
			}
			contents, _ := h.Evidence["permissions"].Get("contents")
			if level, _ := contents.Str(); level != tc.contents {
				t.Errorf("permissions.contents = %q, want %q", level, tc.contents)
			}
		})
	}
}

// TestDetectorSubjectNode: the finding of a detector hit takes unit, scope,
// client and git state from the node the detector named, also when the nodes
// of a unit are not in file order.
func TestDetectorSubjectNode(t *testing.T) {
	src := []byte("on: issue_comment\njobs:\n  audit:\n    permissions: write-all\n    steps: [{run: echo}, {run: claude -p audit}]\n")
	var nodes []model.Node
	for _, name := range []string{"c", "a", "b"} {
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/" + name + ".yml", Client: "client-" + name, Scope: model.ScopeProject, Data: src}, parse.StepInput{})
		for _, n := range p.Nodes {
			n.GitTracked = model.NewBool(name == "a", model.Loc{})
			nodes = append(nodes, n)
		}
	}
	slices.Reverse(nodes)
	r := &rules.Rule{ID: "SCN-601", Version: 1, Confidence: "high", Match: rules.Match{Detector: "gha_agent_exposure"}}
	res := rules.EvaluateContext(t.Context(), r, rules.Unit{ID: "local/acme", Nodes: nodes})
	var got []string
	for _, h := range res.Hits {
		tracked, _ := h.Node.GitTracked.Bool()
		got = append(got, strings.Join([]string{h.Detector.Location.Path, h.Node.File, h.Node.Kind, h.Node.Client, strconv.FormatBool(tracked)}, " "))
	}
	want := []string{
		".github/workflows/a.yml .github/workflows/a.yml step client-a true",
		".github/workflows/b.yml .github/workflows/b.yml step client-b false",
		".github/workflows/c.yml .github/workflows/c.yml step client-c false",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("hits (-want +got):\n%s", diff)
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
	// A plain value stands in for every secret template and is put before every
	// secret reference. It has no secret shape: the model would redact that, and
	// a detector copying a value into its output would go unseen.
	const value = "acme-plain-value"
	inModel := false
	secretTemplate := regexp.MustCompile(`\{\{secret:[^}]*\}\}`)
	secretName := regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	fields := []string{"agent", "gate", "id_token_write", "job", "permissions", "secrets_referenced", "trigger", "workflow"}
	names := map[string][]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data = secretTemplate.ReplaceAll(data, []byte(value))
		data = bytes.ReplaceAll(data, []byte("${{ secrets."), []byte(value+"${{ secrets."))
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Data: data}, parse.StepInput{})
		for _, n := range p.Nodes {
			inModel = inModel || strings.Contains(n.Root().String(), value)
		}
		out := dettest.Run(t, d, rules.DetectInput{Nodes: model.NewIndex(p.Nodes...)})
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), value) || strings.Contains(string(b), "{{secret:") {
			t.Fatalf("%s: a value is in the detector output", path)
		}
		for _, h := range out.Hits {
			if diff := cmp.Diff(fields, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Fatalf("%s: evidence fields (-want +got):\n%s", path, diff)
			}
			fixture := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(path)))))
			for _, item := range h.Evidence["secrets_referenced"].Items() {
				s, _ := item.Str()
				if !secretName.MatchString(s) {
					t.Fatalf("%s: secrets_referenced holds %q, not a name", path, s)
				}
				names[fixture] = append(names[fixture], s)
			}
		}
	}
	if !inModel {
		t.Fatal("the value is not in the model, so the output check cannot fail")
	}
	if diff := cmp.Diff(map[string][]string{"tp-4-secret": {"ACME_TOKEN"}}, names); diff != "" {
		t.Fatalf("secret names (-want +got):\n%s", diff)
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
