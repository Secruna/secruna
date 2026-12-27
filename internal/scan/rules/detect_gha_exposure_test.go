// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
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

// exposureInput models workflows as a scan does: each file of files in the
// workflows directory on its own, with the other files readable as local
// actions and reusable workflows.
func exposureInput(t *testing.T, files map[string]string) rules.DetectInput {
	t.Helper()
	read := func(path string, _ int64) ([]byte, error) {
		if data, ok := files[path]; ok {
			return []byte(data), nil
		}
		return nil, fs.ErrNotExist
	}
	var nodes []model.Node
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if strings.HasPrefix(path, ".github/workflows/") {
			p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: path, Data: []byte(files[path])}, parse.StepInput{ReadFile: read})
			nodes = append(nodes, p.Nodes...)
		}
	}
	return rules.DetectInput{Nodes: model.NewIndex(nodes...)}
}

// exposureView is "file:line pointer agent contents=level [secrets] confidence"
// of a hit.
func exposureView(h rules.DetectHit) string {
	agent, _ := h.Evidence["agent"].Str()
	contents, _ := h.Evidence["permissions"].Get("contents")
	level, _ := contents.Str()
	var names []string
	for _, v := range h.Evidence["secrets_referenced"].Items() {
		s, _ := v.Str()
		names = append(names, s)
	}
	return fmt.Sprintf("%s:%d %s %s contents=%s %v %s", filepath.Base(h.Location.Path), h.Location.Line, h.Location.Pointer, agent, level, names, h.Confidence)
}

// TestGHAExposureJoins: an agent step is joined with its own job and workflow
// only, also when files share job ids, and steps from local files are judged
// with the permissions that their job has and located at the calling step.
func TestGHAExposureJoins(t *testing.T) {
	const (
		write  = "    permissions: {contents: write}\n"
		read   = "    permissions: {contents: read}\n"
		cli    = "    steps: [{run: claude -p audit}]\n"
		call   = "    uses: ./.github/workflows/called.yml\n"
		called = ".github/workflows/called.yml"
		action = "runs:\n  using: composite\n  steps:\n    - run: echo\n    - run: codex exec audit\n    - uses: anthropics/claude-code-action@v1\n"
	)
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	for _, tc := range []struct {
		name       string
		files      map[string]string
		want       []string
		unassessed []string
	}{
		{
			name: "workflows with the same job id",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + cli,
				".github/workflows/b.yml": "on: push\njobs:\n  audit:\n" + write + cli,
				".github/workflows/c.yml": "on: issues\njobs:\n  audit:\n" + read + cli,
				".github/workflows/d.yml": "on: issues\njobs:\n  audit:\n" + read + "    env: {T: '${{ secrets.ACME_TOKEN }}'}\n" + cli,
			},
			want: []string{
				"a.yml:5 /jobs/audit/steps/0 claude contents=write [] ",
				"d.yml:6 /jobs/audit/steps/0 claude contents=read [ACME_TOKEN] ",
			},
		},
		{
			name: "several agents and jobs",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  one:\n" + write + "    steps:\n      - run: claude -p audit\n      - run: echo\n      - run: codex exec audit\n  two:\n" + read + cli + "  a/b:\n" + write + cli,
			},
			want: []string{
				"a.yml:6 /jobs/one/steps/0 claude contents=write [] ",
				"a.yml:8 /jobs/one/steps/2 codex contents=write [] ",
				"a.yml:14 /jobs/a~1b/steps/0 claude contents=write [] ",
			},
		},
		{
			name: "local composite action",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + "    steps:\n      - run: echo\n      - uses: ./act\n        with: {t: '${{ secrets.ACME_TOKEN }}'}\n",
				"act/action.yml":          action,
			},
			want: []string{
				"a.yml:7 /jobs/audit/steps/1 anthropics/claude-code-action@v1 contents=write [ACME_TOKEN] ",
				"a.yml:7 /jobs/audit/steps/1 codex contents=write [ACME_TOKEN] ",
			},
		},
		{
			name:       "unread composite action",
			files:      map[string]string{".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + "    steps: [{uses: ./act}, {run: claude -p audit}]\n"},
			want:       []string{"a.yml:5 /jobs/audit/steps/1 claude contents=write [] "},
			unassessed: []string{".github/workflows/a.yml"},
		},
		{
			name: "called workflow without permissions",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + call,
				called:                    "on: workflow_call\njobs:\n  run:\n" + cli,
			},
			want: []string{"a.yml:5 /jobs/audit/steps/0 claude contents=write [] "},
		},
		{
			name: "called jobs reduce the token",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + call,
				called:                    "on: workflow_call\njobs:\n  reads:\n" + read + cli + "  writes:\n" + write + "    steps: [{run: codex exec audit}]\n",
			},
			want: []string{"a.yml:5 /jobs/audit/steps/1 codex contents=write [] "},
		},
		{
			name: "called job reduces the token but has secrets",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + call + "    secrets: inherit\n",
				called:                    "on: workflow_call\njobs:\n  reads:\n" + read + cli,
			},
			want: []string{"a.yml:5 /jobs/audit/steps/0 claude contents=read [*] "},
		},
		{
			name: "called job with unknown permissions",
			files: map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + call,
				called:                    "on: workflow_call\njobs:\n  run:\n    permissions: {contents: maybe}\n" + cli,
			},
			want: []string{"a.yml:5 /jobs/audit/steps/0 claude contents= [] medium"},
		},
		{
			name:       "unread called workflow",
			files:      map[string]string{".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n" + write + call},
			unassessed: []string{".github/workflows/a.yml"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exposureInput(t, tc.files)
			out := dettest.Run(t, d, in)
			var got, unassessed []string
			for _, h := range out.Hits {
				got = append(got, exposureView(h))
				if n := in.Nodes.Nodes()[h.Subject]; n.Kind != parse.KindStep || n.File != h.Location.Path {
					t.Errorf("subject = %s of %s, want the step of %s", n.Kind, n.File, h.Location.Path)
				}
			}
			for _, u := range out.Unassessed {
				unassessed = append(unassessed, u.Path)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unassessed, unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestGHAExposureWriteScopes: the scopes that count as write access are those
// of the model's has_write, with nothing else in the job to report.
func TestGHAExposureWriteScopes(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	source := func(perms string) map[string]string {
		return map[string]string{".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n    permissions: " + perms + "\n    steps: [{run: claude -p audit}]\n"}
	}
	job := exposureInput(t, source("write-all")).Nodes.ByKind(parse.KindJob)[0]
	all, _ := job.Root().Get("permissions_effective")
	seen := map[bool]int{}
	for _, m := range all.Members() {
		in := exposureInput(t, source("{"+m.Key+": write}"))
		v, _ := in.Nodes.ByKind(parse.KindJob)[0].Root().Get("has_write")
		want, known := v.Bool()
		if !known {
			t.Fatalf("%s: has_write is unknown", m.Key)
		}
		seen[want]++
		if got := len(dettest.Run(t, d, in).Hits) == 1; got != want {
			t.Errorf("%s: write: hit = %v, want has_write %v", m.Key, got, want)
		}
	}
	if seen[true] == 0 || seen[false] == 0 {
		t.Fatalf("scopes by has_write = %v, want both", seen)
	}
}

// TestGHAExposureShellFallback: an agent found in a script that does not
// parse as shell is reported with confidence medium.
func TestGHAExposureShellFallback(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	for _, tc := range []struct {
		name, step, want string
		unassessed       int
	}{
		{"parses", "run: claude -p audit", "", 0},
		{"parses without its expressions", "run: claude -p ${{ github.event.issue.title }}", "", 0},
		{"unterminated quote", "run: claude -p \"audit", "medium", 0},
		{"error on another line", "run: \"claude -p audit\\nif true; then\"", "medium", 0},
		{"action", "uses: anthropics/claude-code-action@v1", "", 0},
		{"agent not found", "run: x=$(claude -p audit", "none", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, exposureInput(t, map[string]string{
				".github/workflows/a.yml": "on: issues\njobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - " + tc.step + "\n",
			}))
			got := "none"
			if len(out.Hits) == 1 {
				got = out.Hits[0].Confidence
			}
			if got != tc.want || len(out.Unassessed) != tc.unassessed {
				t.Errorf("confidence = %q, unassessed = %d; want %q, %d", got, len(out.Unassessed), tc.want, tc.unassessed)
			}
		})
	}
}

// TestGHAExposureScalesWithJobs: the work grows with the size of the model and
// not with its square, or one large workflow uses up the detector's deadline
// and leaves the unit not assessed. Allocations stand in for the work, so that
// the test does not depend on the clock.
func TestGHAExposureScalesWithJobs(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("gha_agent_exposure")
	if !ok {
		t.Fatal("gha_agent_exposure is not registered")
	}
	allocs := func(jobs int) float64 {
		var b strings.Builder
		b.WriteString("on: issues\njobs:\n")
		for i := range jobs {
			fmt.Fprintf(&b, "  j%d: {steps: [{run: claude -p audit}]}\n", i)
		}
		in := exposureInput(t, map[string]string{".github/workflows/a.yml": b.String()})
		return testing.AllocsPerRun(1, func() {
			if out, err := d.Detect(t.Context(), in); err != nil || len(out.Hits) != jobs {
				t.Errorf("hits = %d, err = %v, want %d hits", len(out.Hits), err, jobs)
			}
		})
	}
	small, large := allocs(100), allocs(400)
	if large > 6*small {
		t.Errorf("allocations: %.0f for 100 jobs, %.0f for 400; want about 4 times as many", small, large)
	}
}
