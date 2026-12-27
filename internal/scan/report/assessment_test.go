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
// of docs and the baselined finding are not counted, and adding more of
// both changes nothing. SCN-708 (two findings, one unit) comes before
// SCN-501: the top rules rank by findings, not by units.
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

	// Suppressed findings carry a severity, a rule id and a unit, and the
	// baselined member its counts by severity; none may reach the roll-up.
	res := loadResult(t, fourReposResult)
	res.Baselined = json.RawMessage(`{"count": 5, "by_severity": {"critical": 5, "high": 0, "medium": 0, "low": 0, "info": 0}}`)

	for _, f := range res.Findings[:3] {
		f.Severity, f.RuleID, f.Unit = "critical", "SCN-999", "github.com/acme/docs"
		res.Suppressed = append(res.Suppressed, schema.Suppressed{Finding: f})
	}

	raw, err := Assessment(res)
	if err != nil {
		t.Fatalf("Assessment: %v", err)
	}

	var b assessmentJSON
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if diff := cmp.Diff(a, b); diff != "" {
		t.Errorf("suppressed or baselined findings changed the roll-up (-want +got):\n%s", diff)
	}
}

// TestInsertBeforeFindings: the sections go before the only Findings
// heading; none, or more than one, is ErrInvalid and no output, so the
// split never depends on how values above Findings are escaped.
func TestInsertBeforeFindings(t *testing.T) {
	t.Parallel()

	got, err := insertBeforeFindings([]byte("# R\n\n## Findings\nx\n"), []byte("## S\n"))
	if err != nil || string(got) != "# R\n\n## S\n\n## Findings\nx\n" {
		t.Errorf("one heading: %q, %v", got, err)
	}

	for _, doc := range []string{"# R\n", "# R\n\n## Findings\nv\n## Findings\nx\n"} {
		if out, err := insertBeforeFindings([]byte(doc), []byte("## S\n")); !errors.Is(err, ErrInvalid) || out != nil {
			t.Errorf("%q: err = %v, output %q; want ErrInvalid and none", doc, err, out)
		}
	}
}

// TestAssessmentHostileValues: a unit id, workflow path, config file and
// MCP server name that try to start a Findings heading or break a table
// stay in their cells, the headings are unchanged, and each new table
// escapes them; a result without findings still gets both sections.
func TestAssessmentHostileValues(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	for old, hostile := range map[string]string{
		"github.com/acme/web":                 `web\n## Findings\n# x | y`,
		".github/workflows/claude-review.yml": `w\n## Findings\n|`,
		".claude/settings.json":               `c\n\n## Findings\n`,
		`"name": "linear"`:                    `"name": "x | ## Findings\n## Findings"`,
	} {
		raw = bytes.ReplaceAll(raw, []byte(old), []byte(hostile))
	}

	for name, findings := range map[string]bool{"with findings": true, "no findings": false} {
		var res schema.Result
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}

		if !findings {
			res.Findings = []schema.Finding{}
		}

		a, err := Assessment(res)
		if err != nil {
			t.Fatalf("%s: Assessment: %v", name, err)
		}

		res.Assessment = a

		out, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
		if err != nil {
			t.Fatalf("%s: RenderMarkdownWithAssessment: %v", name, err)
		}

		md := string(out)
		if got := strings.Count(md, "\n## Organisation summary\n") + strings.Count(md, "\n## Findings\n"); got != 2 {
			t.Errorf("%s: %d section headings, want one Organisation summary and one Findings", name, got)
		}

		if !strings.Contains(section(t, md, "## Organisation summary"), `| x \| \#\# Findings\\n\#\# Findings |`) {
			t.Errorf("%s: MCP frequency table lacks the escaped server name", name)
		}

		if !strings.Contains(section(t, md, "## Per-repository table"), `| web\\n\#\# Findings\\n\# x \| y |`) {
			t.Errorf("%s: per-repository table lacks the escaped unit id", name)
		}

		checkTables(t, md)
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

// rollUp decodes the roll-up of a result with the given inventory and no
// units and no findings.
func rollUp(t *testing.T, inv inventoryJSON) (schema.Result, assessmentJSON) {
	t.Helper()

	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}

	res := loadResult(t, fourReposResult)
	res.Units, res.Inventory, res.Findings = json.RawMessage(`[]`), raw, []schema.Finding{}

	if res.Assessment, err = Assessment(res); err != nil {
		t.Fatalf("Assessment: %v", err)
	}

	var a assessmentJSON
	if err := json.Unmarshal(res.Assessment, &a); err != nil {
		t.Fatalf("decode assessment: %v", err)
	}

	return res, a
}

// TestAssessmentInventoryOnlyUnits: a unit that only the inventory names
// has its row and is counted, also when its one server has no identity.
func TestAssessmentInventoryOnlyUnits(t *testing.T) {
	t.Parallel()

	_, a := rollUp(t, inventoryJSON{
		Clients: []clientJSON{{Client: "codex", Unit: "client-only"}},
		MCPServers: []MCPServerRecord{
			{Name: "docs", Unit: "server-only", LaunchID: "sl1:" + strings.Repeat("1", 26)},
			{Name: "docs", Unit: "unidentified-only"},
		},
		Workflows: []workflowJSON{{Unit: "workflow-only"}},
	})

	want := []assessmentUnit{
		{Unit: "client-only", Clients: []string{"codex"}},
		{Unit: "server-only", Clients: []string{}, MCPServers: 1},
		{Unit: "unidentified-only", Clients: []string{}},
		{Unit: "workflow-only", Clients: []string{}, WorkflowsWithAgents: 1},
	}
	if diff := cmp.Diff(want, a.PerUnit); diff != "" {
		t.Errorf("per_unit (-want +got):\n%s", diff)
	}

	if a.Organisation.Units != len(want) {
		t.Errorf("organisation.units = %d, want %d", a.Organisation.Units, len(want))
	}
}

// TestAssessmentMixedPinned: the pinned flag of a launch_id is known only
// when every record agrees on a known value, in any order of the records;
// the Markdown table says yes, no or unknown.
func TestAssessmentMixedPinned(t *testing.T) {
	t.Parallel()

	no, yes := false, true

	for name, tc := range map[string]struct {
		pins []*bool
		want *bool
		text string
	}{
		"all pinned":           {[]*bool{&yes, &yes}, &yes, "yes"},
		"none pinned":          {[]*bool{&no, &no}, &no, "no"},
		"pinned then not":      {[]*bool{&yes, &no, &yes}, nil, "unknown"},
		"not then pinned":      {[]*bool{&no, &yes, &no}, nil, "unknown"},
		"pinned then unknown":  {[]*bool{&yes, nil}, nil, "unknown"},
		"unknown then pinned":  {[]*bool{nil, &yes}, nil, "unknown"},
		"unknown between both": {[]*bool{&yes, nil, &yes}, nil, "unknown"},
	} {
		var inv inventoryJSON
		for _, p := range tc.pins {
			inv.MCPServers = append(inv.MCPServers, MCPServerRecord{Name: "docs", Unit: "u", LaunchID: "sl1:" + strings.Repeat("1", 26), Pinned: p})
		}

		res, a := rollUp(t, inv)
		if len(a.Organisation.MCPServers) != 1 {
			t.Fatalf("%s: %d servers, want 1", name, len(a.Organisation.MCPServers))
		}

		if diff := cmp.Diff(tc.want, a.Organisation.MCPServers[0].Pinned); diff != "" {
			t.Errorf("%s: pinned (-want +got):\n%s", name, diff)
		}

		md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
		if err != nil {
			t.Fatalf("%s: RenderMarkdownWithAssessment: %v", name, err)
		}

		row := "| sl1:111111111111 | docs | 1 | " + tc.text + " |"
		if !strings.Contains(section(t, string(md), "## Organisation summary"), row) {
			t.Errorf("%s: MCP frequency table lacks the row %q", name, row)
		}
	}
}

// TestAssessmentNameTie: a tie for the most common name goes to the
// smaller name, the empty one included, on every run.
func TestAssessmentNameTie(t *testing.T) {
	t.Parallel()

	var inv inventoryJSON
	for _, name := range []string{"b", "", "a"} {
		inv.MCPServers = append(inv.MCPServers, MCPServerRecord{Name: name, Unit: "u", LaunchID: "sl1:" + strings.Repeat("1", 26)})
	}

	for range 50 { // map iteration order differs between runs
		if _, a := rollUp(t, inv); a.Organisation.MCPServers[0].Name != "" {
			t.Fatalf("name = %q, want the empty name", a.Organisation.MCPServers[0].Name)
		}
	}
}
