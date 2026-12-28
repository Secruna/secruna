// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// scn704 is the worked example of scan-engine §5.5 for a unit aggregate.
const (
	scn704Fingerprint = "sha256:5ea93d62a06245a7c7f06f1b94742fe57dfac0cc4c7cc7c21c88ecd68a91ad13"
	scn704ID          = "f_9feb5afb06ea"
)

// builtinRule returns a copy of the built-in rule id.
func builtinRule(t *testing.T, id string) *rules.Rule {
	t.Helper()
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == id })
	if i < 0 {
		t.Fatalf("%s is not in the catalogue", id)
	}
	r := *all[i]
	return &r
}

func fileHit(file string) rules.Hit {
	return rules.Hit{Node: model.Node{Kind: "file", Unit: acme, File: file, Scope: model.ScopeProject, Fields: []model.Member{
		{Key: "agent_config", Value: model.NewBool(true, model.Loc{})},
	}}}
}

// TestBuildUnitAggregate: a rule with aggregate: unit gives one finding at
// the first triggering file at line 1, the other files (each once, not the
// first again) in related_locations, and the fingerprint of path "." and
// anchor unit: (scan-engine §5.1 location row, §5.5 worked example).
func TestBuildUnitAggregate(t *testing.T) {
	t.Parallel()
	r := builtinRule(t, "SCN-704")
	raw := Raw{Hit: fileHit(".claude/settings.json"), Branch: "file", Others: []rules.Hit{
		fileHit(".mcp.json"), fileHit(".mcp.json"), fileHit(".claude/settings.json"), fileHit(".github/workflows/review.yml"),
	}}
	got, err := Build(r, []Raw{raw})
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	f := got[0]
	if f.Fingerprint != scn704Fingerprint || f.ID != scn704ID {
		t.Errorf("fingerprint, id = %s, %s; want %s, %s", f.Fingerprint, f.ID, scn704Fingerprint, scn704ID)
	}
	if diff := cmp.Diff(Location{Path: ".claude/settings.json", StartLine: 1}, f.Location); diff != "" {
		t.Errorf("location (-want +got):\n%s", diff)
	}
	want := []Location{{Path: ".mcp.json", StartLine: 1}, {Path: ".github/workflows/review.yml", StartLine: 1}}
	if diff := cmp.Diff(want, f.RelatedLocations); diff != "" {
		t.Errorf("related_locations (-want +got):\n%s", diff)
	}
}

// TestBuildUnitAggregateFailsClosed: a group hit without a usable path is
// not dropped silently; Build fails and the caller reports not assessed. A
// file aggregate is still refused.
func TestBuildUnitAggregateFailsClosed(t *testing.T) {
	t.Parallel()
	r := builtinRule(t, "SCN-704")
	for _, tc := range []struct {
		name string
		agg  string
		raw  Raw
		want error
	}{
		{"related hit without a path", "unit", Raw{Hit: fileHit(".mcp.json"), Others: []rules.Hit{fileHit("")}}, ErrLocation},
		{"related path leaves the unit", "unit", Raw{Hit: fileHit(".mcp.json"), Others: []rules.Hit{fileHit("../x/.mcp.json")}}, ErrLocation},
		{"first hit without a path", "unit", Raw{Hit: fileHit("")}, ErrLocation},
		{"aggregate: file", "file", Raw{Hit: fileHit(".mcp.json")}, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := *r
			c.Report.Aggregate = tc.agg
			got, err := Build(&c, []Raw{tc.raw})
			if !errors.Is(err, tc.want) || got != nil {
				t.Errorf("Build() = %d findings, %v; want none and %v", len(got), err, tc.want)
			}
		})
	}
}

// writeRepo writes files (unit-relative path to content) into a new git
// repository and returns its root.
func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	files[".git/HEAD"] = "ref: refs/heads/main\n"
	for name, data := range files {
		p := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

// TestScanCodeownersInput: a repository unit whose CODEOWNERS file was read
// and parsed gives the rules the codeowners input, so SCN-704 (requires
// codeowners) is evaluated and reports one unit finding listing both
// unowned paths; owned paths give nothing; a unit without CODEOWNERS, or
// whose CODEOWNERS file does not parse (too many pattern segments) or is
// over GitHub's size limit, fails closed as rule_skipped with no finding.
func TestScanCodeownersInput(t *testing.T) {
	r := builtinRule(t, "SCN-704")
	for _, tc := range []struct {
		name       string
		codeowners string // "" for none
		finding    bool
		skipped    bool
	}{
		{"src only", "/src/ @acme/dev\n", true, false},
		{"agent config owned", "/.claude/ @acme/sec\n/.mcp.json @acme/sec\n", false, false},
		{"no codeowners", "", false, true},
		// Valid lines whose pattern segments together exceed the file-wide limit.
		{"unparsable codeowners", strings.Repeat("/a/b/c/d/e/f/g/h @acme/dev\n", parse.MaxCodeownersSegments/8+1), false, true},
		{"oversized codeowners", "/src/ @acme/dev\n#" + strings.Repeat("x", parse.MaxCodeownersBytes) + "\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			write := func(name, data string) {
				p := filepath.Join(repo, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(".git/HEAD", "ref: refs/heads/main\n")
			write(".claude/settings.json", "{}\n")
			write(".mcp.json", "{\"mcpServers\": {}}\n")
			if tc.codeowners != "" {
				write(".github/CODEOWNERS", tc.codeowners)
			}
			got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{r}})
			if err != nil {
				t.Fatal(err)
			}
			skipped := slices.ContainsFunc(got.NotAssessed, func(n schema.NotAssessed) bool {
				return n.RuleID == "SCN-704" && n.Reason == "rule_skipped"
			})
			if skipped != tc.skipped || (!tc.skipped && len(got.NotAssessed) != 0) {
				t.Errorf("not assessed = %+v, want rule_skipped %v and nothing else", got.NotAssessed, tc.skipped)
			}
			if !tc.finding {
				if len(got.Findings) != 0 {
					t.Errorf("findings = %+v, want none", got.Findings)
				}
				return
			}
			if len(got.Findings) != 1 {
				t.Fatalf("findings = %+v, want one", got.Findings)
			}
			f := got.Findings[0]
			if f.Fingerprint != scn704Fingerprint || f.Location.Path != ".claude/settings.json" || f.Location.StartLine != 1 {
				t.Errorf("finding at %+v with %s, want .claude/settings.json:1 with %s", f.Location, f.Fingerprint, scn704Fingerprint)
			}
			var ev struct {
				Paths []string `json:"unprotected_paths"`
			}
			if err := json.Unmarshal(f.Evidence, &ev); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]string{".claude/settings.json", ".mcp.json"}, ev.Paths); diff != "" {
				t.Errorf("unprotected_paths (-want +got):\n%s", diff)
			}
			if len(f.RelatedLocations) != 1 || f.RelatedLocations[0].Path != ".mcp.json" {
				t.Errorf("related_locations = %+v, want .mcp.json", f.RelatedLocations)
			}
		})
	}
}

// TestScanSCN704WorkflowBranch: through the production path (rules with a
// requires block are evaluated by rules.EvaluateContext, then grouped per
// unit), a GitHub Actions job with an agent step in an unowned workflow is a
// hit of the workflow branch (unit_has with same: [file]); hits of the file
// and workflow branches group into one finding; an owned workflow, and a
// workflow without an agent step, are left out.
func TestScanSCN704WorkflowBranch(t *testing.T) {
	r := builtinRule(t, "SCN-704")
	const (
		instructions = ".github/copilot-instructions.md"
		review       = ".github/workflows/review.yml"
		agentJob     = "on: pull_request\npermissions:\n  contents: read\njobs:\n  review:\n    runs-on: ubuntu-latest\n" +
			"    steps:\n      - uses: anthropics/claude-code-action@v1\n"
		twoJobs  = agentJob + "  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
		plainJob = "on: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n" +
			"    steps:\n      - uses: actions/checkout@v4\n      - run: make test\n"
	)
	type want struct {
		Location string
		Related  []string
		Paths    []string `json:"unprotected_paths"`
		Kind     []string `json:"kind"`
	}
	for _, tc := range []struct {
		name       string
		codeowners string
		workflow   string
		want       *want // nil for no finding
	}{
		{
			"file and workflow group into one finding", "/.claude/ @acme/platform\n", agentJob,
			&want{instructions, []string{review}, []string{instructions, review}, []string{"file", "workflow"}},
		},
		{
			"workflow branch alone", "/.claude/ @acme/platform\n/.github/copilot-instructions.md @acme/platform\n", agentJob,
			&want{review, nil, []string{review}, []string{"workflow"}},
		},
		{
			"two agent jobs of one workflow list it once", "/.claude/ @acme/platform\n", twoJobs,
			&want{instructions, []string{review}, []string{instructions, review}, []string{"file", "workflow"}},
		},
		{"owned workflow", "/.claude/ @acme/platform\n/.github/ @acme/platform\n", agentJob, nil},
		{"workflow without an agent step", "/.claude/ @acme/platform\n/.github/copilot-instructions.md @acme/platform\n", plainJob, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := writeRepo(t, map[string]string{
				".github/CODEOWNERS":    tc.codeowners,
				instructions:            "Run the unit tests before you commit.\n",
				review:                  tc.workflow,
				".claude/settings.json": "{ \"permissions\": { \"allow\": [\"Bash(npm test)\"] } }\n",
			})
			got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{r}})
			if err != nil {
				t.Fatal(err)
			}
			if len(got.NotAssessed) != 0 {
				t.Errorf("not assessed = %+v, want none", got.NotAssessed)
			}
			if tc.want == nil {
				if len(got.Findings) != 0 {
					t.Errorf("findings = %+v, want none", got.Findings)
				}
				return
			}
			if len(got.Findings) != 1 {
				t.Fatalf("findings = %+v, want one", got.Findings)
			}
			f := got.Findings[0]
			var g want
			if err := json.Unmarshal(f.Evidence, &g); err != nil {
				t.Fatal(err)
			}
			g.Location = f.Location.Path
			for _, l := range f.RelatedLocations {
				g.Related = append(g.Related, l.Path)
			}
			if diff := cmp.Diff(*tc.want, g); diff != "" {
				t.Errorf("finding (-want +got):\n%s", diff)
			}
			if f.Fingerprint != scn704Fingerprint || f.Location.StartLine != 1 {
				t.Errorf("fingerprint, line = %s, %d; want %s, 1", f.Fingerprint, f.Location.StartLine, scn704Fingerprint)
			}
		})
	}
}

// TestScanSCN704InstructionFiles: AGENTS.md and CLAUDE.md are agent
// configuration at the repository root and in every directory below it; an
// owned one is not listed.
func TestScanSCN704InstructionFiles(t *testing.T) {
	r := builtinRule(t, "SCN-704")
	for _, tc := range []struct {
		name       string
		codeowners string
		want       []string // unprotected_paths, nil for no finding
	}{
		{"both unowned", "/src/ @acme/dev\n", []string{"AGENTS.md", "CLAUDE.md", "docs/AGENTS.md", "docs/CLAUDE.md"}},
		{"AGENTS.md owned", "/AGENTS.md @acme/dev\n", []string{"CLAUDE.md", "docs/AGENTS.md", "docs/CLAUDE.md"}},
		{"CLAUDE.md owned", "/CLAUDE.md @acme/dev\n", []string{"AGENTS.md", "docs/AGENTS.md", "docs/CLAUDE.md"}},
		{"both owned at the root", "/AGENTS.md @acme/dev\n/CLAUDE.md @acme/dev\n", []string{"docs/AGENTS.md", "docs/CLAUDE.md"}},
		{"all owned", "AGENTS.md @acme/dev\nCLAUDE.md @acme/dev\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := writeRepo(t, map[string]string{
				".github/CODEOWNERS": tc.codeowners,
				"AGENTS.md":          "Run the unit tests before you commit.\n",
				"CLAUDE.md":          "Run the unit tests before you commit.\n",
				"docs/AGENTS.md":     "Keep the pages short.\n",
				"docs/CLAUDE.md":     "Keep the pages short.\n",
			})
			got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{r}})
			if err != nil {
				t.Fatal(err)
			}
			if len(got.NotAssessed) != 0 {
				t.Errorf("not assessed = %+v, want none", got.NotAssessed)
			}
			var paths []string
			for _, f := range got.Findings {
				var ev struct {
					Paths []string `json:"unprotected_paths"`
				}
				if err := json.Unmarshal(f.Evidence, &ev); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, ev.Paths...)
			}
			if diff := cmp.Diff(tc.want, paths); diff != "" || len(got.Findings) > 1 {
				t.Errorf("%d findings, unprotected_paths (-want +got):\n%s", len(got.Findings), diff)
			}
		})
	}
}

// TestSCN705ClaudeOnFailure: the Claude Code branch matches a pre-execution
// hook whose on_failure is anything but block, so a value the hook producer
// might pass through unchecked is a finding, never a silent pass; block is
// not a finding; an Unknown on_failure is not assessed.
func TestSCN705ClaudeOnFailure(t *testing.T) {
	t.Parallel()
	r := builtinRule(t, "SCN-705")
	p, err := compileRule(r) // SCN-705 has no requires block: the engine runs its plan
	if err != nil {
		t.Fatal(err)
	}
	hook := func(onFailure model.Value) model.Node {
		return model.Node{Kind: "hook", Unit: acme, File: ".claude/settings.json", Scope: model.ScopeProject, Client: "claude-code", Fields: []model.Member{
			{Key: "event", Value: model.NewString("PreToolUse", "", model.Loc{})},
			{Key: "pre_execution", Value: model.NewBool(true, model.Loc{})},
			{Key: "handler_type", Value: model.NewString("command", "", model.Loc{})},
			{Key: "on_failure", Value: onFailure},
		}}
	}
	for _, tc := range []struct {
		name      string
		onFailure model.Value
		want      rules.Outcome
	}{
		{"absent", model.NewNull(model.Loc{}), rules.OutcomeMatch},
		{"continue", model.NewString("continue", "", model.Loc{}), rules.OutcomeMatch},
		{"unrecognised string", model.NewString("ignore", "", model.Loc{}), rules.OutcomeMatch},
		{"block", model.NewString("block", "", model.Loc{}), rules.OutcomeNoMatch},
		{"unknown", model.NewUnknown("input_unparsed", model.Loc{}), rules.OutcomeNotAssessed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := p.Evaluate(rules.Unit{ID: acme, Nodes: []model.Node{hook(tc.onFailure)}}, rules.Env{})
			if got.Outcome != tc.want {
				t.Errorf("outcome = %v (%+v), want %v", got.Outcome, got, tc.want)
			}
		})
	}
}
