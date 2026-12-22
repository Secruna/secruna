// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// The four-repository fixture: units api, app, docs and web of acme, one
// MCP server (sl1:111…) in api, app and web under three names, a suppressed
// critical finding in docs and one baselined finding.
const (
	fourReposResult     = "testdata/assessment/four-repos-result.json"
	fourReposGoldenJSON = "testdata/assessment/four-repos.golden.json"
	fourReposGoldenMD   = "testdata/assessment/four-repos.golden.md"
)

// withAssessment loads the fixture and calls the report roll-up directly.
// It does not exercise CLI flag handling or dispatch.
func withAssessment(t *testing.T) (schema.Result, assessmentJSON) {
	t.Helper()

	res := loadResult(t, fourReposResult)

	raw, err := Assessment(res)
	if err != nil {
		t.Fatalf("Assessment: %v", err)
	}

	res.Assessment = raw

	var a assessmentJSON
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatalf("decode assessment: %v", err)
	}

	return res, a
}

// TestAssessmentGolden: the JSON member (through RenderJSON, so checked
// against the schema) and the Markdown report of the four-repository
// fixture match their golden files.
func TestAssessmentGolden(t *testing.T) {
	t.Parallel()

	res, _ := withAssessment(t)

	out, err := RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("decode result: %v", err)
	}

	var member bytes.Buffer
	if err := json.Indent(&member, doc["assessment"], "", "  "); err != nil {
		t.Fatalf("indent assessment: %v", err)
	}

	checkGolden(t, fourReposGoldenJSON, member.String()+"\n")

	md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{GeneratedAt: generatedAt()})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	checkGolden(t, fourReposGoldenMD, string(md))
	checkTables(t, string(md))
}

// TestAssessmentPerUnitOrder: criterion 1, four rows ordered by critical,
// high, medium, low descending, then unit id (api and app tie).
func TestAssessmentPerUnitOrder(t *testing.T) {
	t.Parallel()

	_, a := withAssessment(t)

	var got []string
	for _, u := range a.PerUnit {
		got = append(got, u.Unit)
	}

	want := []string{"github.com/acme/web", "github.com/acme/api", "github.com/acme/app", "github.com/acme/docs"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("per_unit order (-want +got):\n%s", diff)
	}

	if a.Organisation.Units != 4 {
		t.Errorf("organisation.units = %d, want 4", a.Organisation.Units)
	}

	app := a.PerUnit[2]
	if diff := cmp.Diff([]string{"claude-code", "cursor"}, app.Clients); diff != "" || app.MCPServers != 2 || app.WorkflowsWithAgents != 2 {
		t.Errorf("app row = %+v, want clients claude-code and cursor, 2 MCP servers, 2 workflows", app)
	}
}

// TestAssessmentMCPFrequency: criterion 2, the server in three
// repositories is listed once with frequency 3, its most common name and
// its pinned flag; the others follow by launch_id.
func TestAssessmentMCPFrequency(t *testing.T) {
	t.Parallel()

	_, a := withAssessment(t)

	no, yes := false, true
	want := []assessmentMCP{
		{LaunchID: "sl1:" + strings.Repeat("1", 26), Name: "docs", Units: 3, Pinned: &no},
		{LaunchID: "sl1:" + strings.Repeat("2", 26), Name: "linear", Units: 1, Pinned: &yes},
		{LaunchID: "sl1:" + strings.Repeat("3", 26), Name: "search", Units: 1, Pinned: nil},
	}
	if diff := cmp.Diff(want, a.Organisation.MCPServers); diff != "" {
		t.Errorf("mcp_servers_by_frequency (-want +got):\n%s", diff)
	}

	wantClients := []assessmentClient{{"claude-code", 3}, {"codex", 1}, {"cursor", 1}}
	if diff := cmp.Diff(wantClients, a.Organisation.Clients); diff != "" {
		t.Errorf("clients (-want +got):\n%s", diff)
	}
}

// TestAssessmentReportedOnly: criterion 3, the suppressed critical finding
// of docs and the baselined finding are not counted; moving a reported
// finding to suppressed removes it from the roll-up.
func TestAssessmentReportedOnly(t *testing.T) {
	t.Parallel()

	_, a := withAssessment(t)

	want := assessmentCounts{Critical: 3, High: 1, Medium: 2, Low: 1, Info: 2}
	if diff := cmp.Diff(want, a.Organisation.BySeverity); diff != "" {
		t.Errorf("organisation.by_severity (-want +got):\n%s", diff)
	}

	if docs := a.PerUnit[3]; docs.BySeverity != (assessmentCounts{Low: 1, Info: 2}) {
		t.Errorf("docs by_severity = %+v, want low 1 and info 2", docs.BySeverity)
	}

	wantTop := []assessmentRule{
		{"SCN-602", 2, 2}, {"SCN-606", 2, 2}, {"SCN-708", 2, 1}, {"SCN-501", 1, 1}, {"SCN-502", 1, 1},
	}
	if diff := cmp.Diff(wantTop, a.Organisation.TopRules); diff != "" {
		t.Errorf("top_rules (-want +got):\n%s", diff)
	}

	res := loadResult(t, fourReposResult)
	moved := res.Findings[len(res.Findings)-1] // web, SCN-502, high
	res.Findings = res.Findings[:len(res.Findings)-1]
	res.Suppressed = append(res.Suppressed, schema.Suppressed{Finding: moved})

	raw, err := Assessment(res)
	if err != nil {
		t.Fatalf("Assessment: %v", err)
	}

	var b assessmentJSON
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if b.Organisation.BySeverity.High != 0 || b.PerUnit[0].Unit != "github.com/acme/api" {
		t.Errorf("after suppressing the high finding: %+v, want no high and api first", b)
	}
}

// TestAssessmentMarkdownSections: criterion 4, the two sections come
// directly before Findings.
func TestAssessmentMarkdownSections(t *testing.T) {
	t.Parallel()

	res, _ := withAssessment(t)

	md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	var headings []string

	for _, line := range strings.Split(string(md), "\n") {
		if strings.HasPrefix(line, "## ") {
			headings = append(headings, line)
		}
	}

	want := []string{
		"## Summary", "## Inventory", "## Organisation summary", "## Per-repository table", "## Findings",
		"## Suppressed findings", "## Baselined", "## Could not be read", "## Not assessed", "## Limits of this scan",
	}
	if diff := cmp.Diff(want, headings); diff != "" {
		t.Errorf("headings (-want +got):\n%s", diff)
	}

	if !strings.Contains(section(t, string(md), "## Per-repository table"), "| github.com/acme/web | 1 | 1 | 0 | 0 | 0 |") {
		t.Errorf("per-repository table lacks the web row")
	}
}

// TestNoAssessmentWithoutFlag exercises criterion 5 through the real CLI.
// The positive case makes sure the same scan can produce an assessment.
func TestNoAssessmentWithoutFlag(t *testing.T) {
	t.Parallel()

	// tools/go is a POSIX shell script; on Windows the toolchain of go.mod is on PATH.
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../../tools/go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}
	build := exec.CommandContext(t.Context(), goTool, "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}

	root := t.TempDir()
	var repos []string

	for _, name := range []string{"api", "app", "docs", "web"} {
		repo := filepath.Join(root, name)
		repos = append(repos, repo)
		if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name string
		flag []string
		want bool
	}{
		{name: "without flag"},
		{name: "with flag", flag: []string{"--report", "assessment"}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{
				"scan", "--output", "json", "--scope", "repo", "--fail-on", "none",
				"--deterministic", "--today", "2026-11-20",
			}, tc.flag...)
			args = append(args, repos...)
			cmd := exec.CommandContext(t.Context(), bin, args...)
			cmd.Dir = root
			cmd.Env = []string{"HOME=" + filepath.Join(root, "home"), "USERPROFILE=" + filepath.Join(root, "home"), "PATH=/usr/bin:/bin"}

			var stderr bytes.Buffer
			cmd.Stderr = &stderr

			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("scan: %v\nstderr: %s", err, stderr.String())
			}

			var res schema.Result
			if err := json.Unmarshal(out, &res); err != nil {
				t.Fatalf("decode scan result: %v", err)
			}

			if got := bytes.Contains(res.Run, []byte("--report")); got != tc.want {
				t.Errorf("run.flags records --report = %v, want %v", got, tc.want)
			}

			var units []unitJSON
			if err := json.Unmarshal(res.Units, &units); err != nil || len(units) != 4 {
				t.Fatalf("scan units = %d, error = %v; want four fixture repositories", len(units), err)
			}

			var doc map[string]json.RawMessage
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("decode result members: %v", err)
			}

			if _, present := doc["assessment"]; present != tc.want {
				t.Errorf("assessment member present = %v, want %v", present, tc.want)
			}
		})
	}
}

// TestAssessmentAbsentMember checks renderer omission independently of flags.
func TestAssessmentAbsentMember(t *testing.T) {
	t.Parallel()

	res := loadResult(t, fourReposResult)

	out, err := RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("decode result: %v", err)
	}

	if _, ok := doc["assessment"]; ok {
		t.Errorf("renderer added an assessment member to a result without one")
	}

	plain, err := RenderMarkdown(res, MarkdownOptions{})
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}

	got, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	if diff := cmp.Diff(string(plain), string(got)); diff != "" {
		t.Errorf("Markdown without the roll-up differs (-plain +got):\n%s", diff)
	}
}

// TestAssessmentFailsClosed: an unknown severity, an inventory or units
// member that does not decode, and an assessment member that does not
// decode are errors and no output; a hostile server name is escaped.
func TestAssessmentFailsClosed(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*schema.Result){
		"unknown severity":    func(r *schema.Result) { r.Findings[0].Severity = "severe" },
		"inventory undecoded": func(r *schema.Result) { r.Inventory = json.RawMessage(`[]`) },
		"units undecoded":     func(r *schema.Result) { r.Units = json.RawMessage(`null`) },
	} {
		res := loadResult(t, fourReposResult)
		mutate(&res)

		if _, err := Assessment(res); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}

	res := loadResult(t, fourReposResult)
	res.Assessment = json.RawMessage(`{"per_unit": 3}`)

	if out, err := RenderMarkdownWithAssessment(res, MarkdownOptions{}); !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("undecodable assessment: err = %v, output %d bytes; want ErrInvalid and none", err, len(out))
	}

	res = loadResult(t, fourReposResult)
	res.Inventory = bytes.Replace(res.Inventory, []byte(`"name": "linear"`), []byte(`"name": "x | ## Findings"`), 1)

	raw, err := Assessment(res)
	if err != nil {
		t.Fatalf("Assessment: %v", err)
	}

	res.Assessment = raw

	md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	if !strings.Contains(string(md), `x \| \#\# Findings`) {
		t.Errorf("hostile server name not escaped")
	}

	checkTables(t, string(md))
}
