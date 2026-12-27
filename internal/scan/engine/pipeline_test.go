// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

func TestRunGHAExposure(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range plans {
		if p.Rule.ID != "SCN-601" {
			continue
		}
		data, err := os.ReadFile("../../../rules/SCN-601.tests/tp-3-unknown/tree/dot-github/workflows/audit.yml")
		if err != nil {
			t.Fatal(err)
		}
		produced := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Scope: model.ScopeProject, Data: data}, parse.StepInput{})
		u := rules.Unit{Nodes: produced.Nodes}
		fs, na, err := runRule(t.Context(), p.Rule, "local/acme", u)
		if err != nil || len(na) != 0 || len(fs) != 1 {
			t.Fatalf("findings=%d not assessed=%v err=%v", len(fs), na, err)
		}
		if fs[0].Confidence != "medium" || !strings.Contains(fs[0].Message, "unknown (repository default)") {
			t.Fatal("unknown permissions lost in pipeline")
		}
		runner, err := rules.NewRunner(nil, rules.BuiltinRegistry())
		if err != nil {
			t.Fatal(err)
		}
		out, err := runner.Run(t.Context(), []rules.RunUnit{{ID: "local/acme", Unit: u}})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range out.Hits {
			if h.Rule == "SCN-601" && h.Detector != nil {
				return
			}
		}
		t.Fatal("runner dropped detector hit")
	}
	t.Fatal("missing SCN-601")
}

// TestScanGHAExposureGateCase: the case gate-present of a detector hit is
// applied once, so the finding is high with exactly one modifier.
func TestScanGHAExposureGateCase(t *testing.T) {
	const workflow = "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	for _, d := range []string{filepath.Join(root, ".git"), dir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.yml"), []byte(workflow), 0o600); err != nil {
		t.Fatal(err)
	}
	set := slices.DeleteFunc(accessRuleSet(t), func(r *rules.Rule) bool { return r.ID != "SCN-601" })
	res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: set})
	if err != nil || len(res.NotAssessed) != 0 || len(res.Findings) != 1 {
		t.Fatalf("findings=%d not assessed=%v err=%v", len(res.Findings), res.NotAssessed, err)
	}
	f := res.Findings[0]
	var ev struct {
		Mods []Modifier `json:"severity_modifiers"`
	}
	if err := json.Unmarshal(f.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	want := []Modifier{{Modifier: "case:gate-present", From: "critical", To: "high", Note: "An access gate limits who can trigger the agent."}}
	if diff := cmp.Diff(want, ev.Mods); diff != "" || f.Severity != "high" || f.Confidence != "high" {
		t.Errorf("severity=%s confidence=%s, modifiers (-want +got):\n%s", f.Severity, f.Confidence, diff)
	}
}

// TestRunRuleSeverityCaseNeedsKnownGitState shows stage 5 on SCN-501: the
// case "tracked" raises high to critical only when git_tracked is true; when
// the git state is unknown (no index reader yet) or false, the case does not
// apply (scan-engine §4.6 step 2).
func TestRunRuleSeverityCaseNeedsKnownGitState(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue

	rs, err := cat.Rules()
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}

	var r *rules.Rule

	for _, x := range rs {
		if x.ID == "SCN-501" {
			r = x
		}
	}

	if r == nil {
		t.Fatal("SCN-501 is not a built-in rule")
	}

	value := "lin" + "_api_" + "0123456789abcdefghij" + "ABCDEFGHIJKL"
	data := []byte(`{"mcpServers":{"linear":{"command":"npx","env":{"LINEAR_API_KEY":"` + value + `"}}}}`)

	for _, tc := range []struct {
		name    string
		tracked model.Value
		want    string
	}{
		{"unknown", model.Value{}, "high"},
		{"untracked", model.NewBool(false, model.Loc{}), "high"},
		{"tracked", model.NewBool(true, model.Loc{}), "critical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := parse.ModelClaudeMCP(context.Background(), parse.Input{Unit: "github.com/acme/app", Path: ".mcp.json", Data: data, Syntax: parse.SyntaxJSON}, mcpid.Context{Workspace: "/work/acme"})
			for i := range p.Nodes {
				p.Nodes[i].GitTracked = tc.tracked
			}

			fs, na, err := runRule(t.Context(), r, "github.com/acme/app", rules.Unit{Nodes: p.Nodes})
			if err != nil || len(na) != 0 || len(fs) != 1 {
				t.Fatalf("runRule = %d findings, %v not assessed, %v; want 1 finding", len(fs), na, err)
			}

			if fs[0].Severity != tc.want {
				t.Errorf("severity = %s, want %s", fs[0].Severity, tc.want)
			}

			var ev struct {
				Mods []struct{ Modifier, From, To string } `json:"severity_modifiers"`
			}
			if err := json.Unmarshal(fs[0].Evidence, &ev); err != nil {
				t.Fatalf("evidence: %v", err)
			}

			if raised := len(ev.Mods) == 1 && ev.Mods[0].Modifier == "case:tracked"; raised != (tc.want == "critical") {
				t.Errorf("severity_modifiers = %+v", ev.Mods)
			}
		})
	}
}

func TestMCPShadowingPipeline(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, r := range set {
		if r.ID == "SCN-507" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("SCN-507 missing")
	}
	project := parse.ModelMCPServers(t.Context(), parse.UnitInput{ID: "local/acme", Kind: "repository"}, parse.FileInput{
		Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Data: []byte(`{"mcpServers":{"github":{"command":"npx","args":["@acme/mcp@2.0.0"]}}}`),
	}, mcpid.Context{Workspace: "/work/acme"})
	user := parse.ModelMCPServers(t.Context(), parse.UnitInput{ID: "user", Kind: "user"}, parse.FileInput{
		Path: "~/.claude.json", Client: "claude-code", Scope: model.ScopeUser, Format: "json", Data: []byte(`{"mcpServers":{"github":{"command":"npx","args":["@acme/mcp@1.0.0"]}},"projects":{"/work/example":{"mcpServers":{"github":{"command":"other"}}}}}`),
	}, mcpid.Context{})
	unit := rules.Unit{ID: "local/acme", Workspace: "/work/acme", Nodes: project.Nodes, UserNodes: model.NewIndex(user.Nodes...), Scan: model.NewMap([]model.Member{{Key: "scope", Value: model.NewString("all", "", model.Loc{})}}, model.Loc{})}
	findings, na, err := runRule(t.Context(), rule, unit.ID, unit)
	if err != nil || len(na) != 0 || len(findings) != 1 {
		t.Fatalf("findings=%d, not_assessed=%v, err=%v", len(findings), na, err)
	}
	f := findings[0]
	if f.Unit != unit.ID || f.Severity != "high" || f.Location.Path != ".mcp.json" || len(f.RelatedLocations) != 1 || f.RelatedLocations[0].Path != "~/.claude.json" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	var evidence struct {
		Definitions []struct {
			LaunchID string `json:"launch_id"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, version := range []string{"2.0.0", "1.0.0"} {
		launch, err := mcpid.LaunchID(mcpid.Entry{Command: "npx", Args: []string{"@acme/mcp@" + version}}, mcpid.Context{})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, launch.ID[:16])
	}
	for _, d := range evidence.Definitions {
		got = append(got, d.LaunchID)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("launch IDs (-want +got): %s", diff)
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(`{"mcpServers":{"github":{"command":"npx","args":["@acme/mcp@2.0.0"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	scanned, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{rule}, UserNodes: unit.UserNodes})
	if err != nil || len(scanned.Findings) != 1 || len(scanned.NotAssessed) != 0 {
		t.Fatalf("Scan with user index = %+v, %v", scanned, err)
	}

	matching := user.Nodes
	for i, n := range matching {
		if n.Scope == model.ScopeLocal {
			for j, field := range n.Fields {
				if field.Key == "key" {
					matching[i].Fields[j].Value = model.NewString("/projects/~1work~1acme/mcpServers/github", "", model.Loc{})
				}
			}
		}
	}
	unit.UserNodes = model.NewIndex(matching...)
	local, na, err := runRule(t.Context(), rule, unit.ID, unit)
	if err != nil || len(na) != 0 || len(local) != 1 {
		t.Fatalf("local winner: %d, %v, %v", len(local), na, err)
	}
	if local[0].Unit != unit.ID || local[0].Severity != "medium" || local[0].Scope != "local" || local[0].Location.Path != "~/.claude.json" || len(local[0].RelatedLocations) != 2 {
		t.Fatalf("local winner: %+v", local[0])
	}
	// The same local winner on a machine with another home and checkout path
	// has the same fingerprint and id (§5.5).
	moved := slices.Clone(matching)
	for i, n := range moved {
		if n.Scope == model.ScopeLocal {
			moved[i].Fields = slices.Clone(n.Fields)
			for j, field := range moved[i].Fields {
				if field.Key == "key" {
					moved[i].Fields[j].Value = model.NewString("/projects/~1home~1bob~1src~1acme/mcpServers/github", "", model.Loc{})
				}
			}
		}
	}
	other := unit
	other.Workspace, other.UserNodes = "/home/bob/src/acme", model.NewIndex(moved...)
	elsewhere, na, err := runRule(t.Context(), rule, unit.ID, other)
	if err != nil || len(na) != 0 || len(elsewhere) != 1 {
		t.Fatalf("local winner elsewhere: %d, %v, %v", len(elsewhere), na, err)
	}
	if elsewhere[0].Fingerprint != local[0].Fingerprint || elsewhere[0].ID != local[0].ID {
		t.Errorf("local winner fingerprint depends on the machine: %s / %s", local[0].Fingerprint, elsewhere[0].Fingerprint)
	}

	unit.UserNodes = nil
	findings, na, err = runRule(t.Context(), rule, unit.ID, unit)
	if err != nil || len(findings) != 0 || len(na) != 1 || na[0].Reason != "scope_not_scanned" {
		t.Fatalf("missing user: %d, %v, %v", len(findings), na, err)
	}
	unit.UserNodes = model.NewIndex()
	unit.UserUnparsed = []rules.UnparsedFile{{Path: "~/.claude.json", Kinds: []string{"mcp_server"}}}
	_, na, err = runRule(t.Context(), rule, unit.ID, unit)
	if err != nil || len(na) != 1 || na[0].Reason != "input_unparsed" {
		t.Fatalf("unparsed user: %v, %v", na, err)
	}
	if strings.Contains(string(f.Evidence), "other") {
		t.Error("unrelated project leaked into evidence")
	}
}

// TestAccessProduction exercises the public scan entry point, not the golden harness.
func TestAccessProduction(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var selected []*rules.Rule
	for _, r := range set {
		if slices.Contains([]string{"SCN-601", "SCN-602", "SCN-603", "SCN-605"}, r.ID) {
			selected = append(selected, r)
		}
	}
	widen := "uses: anthropics/claude-code-action@v1\n        with: {allowed_non_write_users: '*'}"
	actionStep := "uses: anthropics/claude-code-action@v1\n        with: {claude_args: --dangerously-skip-permissions}"
	run := "run: codex exec --dangerously-bypass-approvals-and-sandbox"
	checkout := "uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n      - "
	workflow := func(trigger, perms, step string) string {
		return "on: " + trigger + "\njobs:\n  audit:\n    permissions: " + perms + "\n    steps:\n      - " + step + "\n"
	}
	for _, tc := range []struct {
		name   string
		files  map[string]string
		want   []string
		linked bool
	}{
		{"widened", map[string]string{"a.yml": workflow("issue_comment", "{contents: write}", widen)}, []string{"SCN-601:critical", "SCN-603:critical"}, true},
		{"action", map[string]string{"a.yml": workflow("issue_comment", "{contents: write}", actionStep)}, []string{"SCN-601:critical", "SCN-605:critical"}, true},
		{"run", map[string]string{"a.yml": workflow("issue_comment", "{contents: write}", run)}, []string{"SCN-601:critical", "SCN-605:critical"}, true},
		{"label", map[string]string{"a.yml": workflow("push", "{issues: write}", widen)}, []string{"SCN-603:medium"}, false},
		{"label-issues", map[string]string{"a.yml": workflow("issues", "{issues: write}", widen)}, []string{"SCN-601:critical", "SCN-603:medium"}, true},
		{"widened-read", map[string]string{"a.yml": workflow("issue_comment", "{contents: read}", widen)}, []string{"SCN-603:high"}, false},
		{"trusted", map[string]string{"a.yml": workflow("push", "{contents: read}", actionStep), "b.yml": workflow("push", "{contents: read}", run)}, []string{"SCN-605:medium", "SCN-605:medium"}, false},
		{"trusted-write", map[string]string{"a.yml": workflow("push", "{contents: write}", run)}, []string{"SCN-605:high"}, false},
		{"trusted-malformed", map[string]string{"a.yml": workflow("push", "{contents: [read]}", run)}, []string{"SCN-605:high"}, false},
		{"checkout-bypass", map[string]string{"a.yml": workflow("pull_request_target", "{contents: read}", checkout+run)}, []string{"SCN-602:critical", "SCN-605:critical"}, true},
		{"checkout-exposed", map[string]string{"a.yml": workflow("pull_request_target", "{contents: write}", checkout+"uses: anthropics/claude-code-action@v1")}, []string{"SCN-601:critical", "SCN-602:critical"}, true},
		{"jobs", map[string]string{"a.yml": workflow("issue_comment", "{contents: write}", "uses: anthropics/claude-code-action@v1") + "  separate:\n    permissions: {contents: read}\n    steps:\n      - " + run + "\n"}, []string{"SCN-601:high", "SCN-605:high"}, false},
		{"workflows", map[string]string{"a.yml": workflow("issue_comment", "{contents: write}", "uses: anthropics/claude-code-action@v1"), "b.yml": workflow("push", "{contents: read}", run)}, []string{"SCN-601:high", "SCN-605:medium"}, false},
		{"checkout", map[string]string{"a.yml": workflow("pull_request_target", "{contents: write}", checkout+"uses: anthropics/claude-code-action@v1")}, []string{"SCN-601:critical", "SCN-602:critical"}, true},
		{"checkout-jobs", map[string]string{"a.yml": workflow("pull_request_target", "{contents: read}", checkout+"uses: anthropics/claude-code-action@v1") + "  separate:\n    permissions: {contents: write}\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"}, []string{"SCN-601:high", "SCN-602:critical"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, ".github", "workflows")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			for name, data := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: selected})
			if err != nil || len(res.NotAssessed) != 0 {
				t.Fatalf("scan: %v; not assessed: %v", err, res.NotAssessed)
			}
			var got []string
			for _, f := range res.Findings {
				got = append(got, f.RuleID+":"+f.Severity)
				if tc.name == "widened" && f.RuleID == "SCN-601" && !strings.Contains(string(f.Evidence), `"gate":"widened"`) {
					t.Error("missing widened gate")
				}
				if tc.linked {
					if len(res.Findings) != 2 || len(f.Related) != 1 {
						t.Fatalf("missing reciprocal links: %+v", f.Related)
					}
					for _, other := range res.Findings {
						if other.RuleID != f.RuleID && (f.Related[0].Fingerprint != other.Fingerprint || f.Related[0].RuleID != other.RuleID || f.Related[0].Relation != "combined_with") {
							t.Error("wrong reciprocal link")
						}
					}
				} else if len(f.Related) != 0 {
					t.Error("cross-group combination")
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("findings (-want +got): %s", diff)
			}
		})
	}
}

// TestAccessExpandedRun: a bypass in a run step of a local composite action or
// local reusable workflow is reported at the calling job, and a script that
// does not parse is not assessed.
func TestAccessExpandedRun(t *testing.T) {
	for _, tc := range []struct {
		name, run string
		findings  int
		assessed  bool
	}{
		{"bypass", "codex exec --yolo review", 2, true},
		{"all tools", "claude -p review --allowedTools Bash", 2, true},
		{"default", "codex exec review", 0, true},
		{"unparsed", "x=$(codex exec --yolo", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range map[string]string{
				".github/workflows/a.yml": "on: issue_comment\njobs:\n  composite:\n    permissions: {contents: read}\n    steps:\n      - uses: ./ci/review\n  reusable:\n    permissions: {contents: read}\n    uses: ./ci/called.yml\n",
				"ci/review/action.yml":    "runs:\n  using: composite\n  steps:\n    - run: " + tc.run + "\n      shell: bash\n",
				"ci/called.yml":           "on: workflow_call\njobs:\n  run:\n    steps:\n      - run: " + tc.run + "\n",
			} {
				file := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
				t.Fatal(err)
			}
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: accessRuleSet(t)})
			if err != nil || (len(res.NotAssessed) == 0) != tc.assessed {
				t.Fatalf("scan: %v; not assessed: %v", err, res.NotAssessed)
			}
			if len(res.Findings) != tc.findings {
				t.Fatalf("findings = %d, want %d", len(res.Findings), tc.findings)
			}
			for _, f := range res.Findings {
				if f.RuleID != "SCN-605" || f.Severity != "high" || f.Location.Path != ".github/workflows/a.yml" {
					t.Errorf("finding %s %s at %s", f.RuleID, f.Severity, f.Location.Path)
				}
			}
		})
	}
}

func accessRuleSet(t *testing.T) []*rules.Rule {
	t.Helper()
	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(r *rules.Rule) bool {
		return r.ID != "SCN-601" && r.ID != "SCN-603" && r.ID != "SCN-605"
	})
}

func TestAccessProductionUnits(t *testing.T) {
	selected := accessRuleSet(t)
	parent := t.TempDir()
	var paths []string
	for _, name := range []string{"acme-a", "acme-b"} {
		root := filepath.Join(parent, name)
		for _, dir := range []string{".git", ".github/workflows"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		step := "uses: anthropics/claude-code-action@v1"
		perms := "write"
		if name == "acme-b" {
			step, perms = "run: codex exec --yolo", "read"
		}
		data := "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: " + perms + "}\n    steps:\n      - " + step + "\n"
		if err := os.WriteFile(filepath.Join(root, ".github/workflows/audit.yml"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, root)
	}
	res, err := Scan(t.Context(), Options{Paths: paths, Rules: selected})
	if err != nil || len(res.NotAssessed) != 0 || len(res.Units) != 2 {
		t.Fatalf("Scan = %+v, %v", res, err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.RuleID+":"+f.Severity)
		if len(f.Related) != 0 {
			t.Error("findings combined across units with identical workflow/job names")
		}
	}
	slices.Sort(got)
	if diff := cmp.Diff([]string{"SCN-601:high", "SCN-605:high"}, got); diff != "" {
		t.Errorf("findings (-want +got): %s", diff)
	}
	slices.Reverse(selected)
	again, err := Scan(t.Context(), Options{Paths: paths, Rules: selected})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(res, again, compareAll()); diff != "" {
		t.Errorf("rule order changed scan (-first +reversed): %s", diff)
	}
}

func TestAccessIncompleteProduction(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"malformed", "on: [push\n"},
		{"absent trigger", "jobs: {audit: {steps: [{run: 'codex exec --yolo'}]}}"},
		{"unknown trigger", "on: 42\njobs: {audit: {steps: [{run: 'codex exec --yolo'}]}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{".git", ".github/workflows"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, ".github/workflows/audit.yml"), []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: accessRuleSet(t)})
			if err != nil || len(res.NotAssessed) == 0 {
				t.Fatalf("want not assessed: %+v, %v", res, err)
			}
			if tc.name == "malformed" && len(res.Findings) != 0 {
				t.Fatal("malformed workflow produced findings")
			}
			for _, f := range res.Findings {
				if f.Severity == "medium" || len(f.Related) > 0 {
					t.Error("missing trigger lowered severity or combined findings")
				}
			}
		})
	}
}

func TestAccessMissingGroupMetadata(t *testing.T) {
	selected := accessRuleSet(t)
	const data = "on: issue_comment\npermissions: {contents: write}\njobs:\n  audit:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with: {claude_args: --dangerously-skip-permissions}\n"
	for _, key := range []string{"workflow", "job"} {
		for _, missing := range []bool{false, true} {
			t.Run(key+"/missing="+strconv.FormatBool(missing), func(t *testing.T) {
				p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{Path: ".github/workflows/audit.yml", Scope: model.ScopeProject, Data: []byte(data)}, parse.StepInput{})
				for i := range p.Nodes {
					if p.Nodes[i].Kind != parse.KindStep {
						continue
					}
					if missing {
						p.Nodes[i].Fields = slices.DeleteFunc(p.Nodes[i].Fields, func(m model.Member) bool { return m.Key == key })
					} else {
						for j := range p.Nodes[i].Fields {
							if p.Nodes[i].Fields[j].Key == key {
								p.Nodes[i].Fields[j].Value = model.NewUnknown("input_unparsed", model.Loc{})
							}
						}
					}
				}
				var scored []Scored
				var unassessed int
				for _, r := range selected {
					fs, na, err := scoreRule(t.Context(), r, "local/acme", rules.Unit{Nodes: p.Nodes}, model.Value{})
					if err != nil {
						t.Fatal(err)
					}
					scored, unassessed = append(scored, fs...), unassessed+len(na)
				}
				final, err := finishFindings(scored)
				if err != nil || unassessed == 0 {
					t.Fatalf("missing metadata must be not assessed: %v, %v", unassessed, err)
				}
				for _, f := range final {
					if len(f.Related) != 0 || f.Severity != "high" {
						t.Error("unknown group combined findings")
					}
				}
			})
		}
	}
}
