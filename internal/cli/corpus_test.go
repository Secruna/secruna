// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	stdcmp "cmp"
	"encoding/json"
	"errors"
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
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// incidentRules are the rules each incident fixture must exercise
// (scan-rules-catalogue §8 items 1 and 2, scan-engine §13.1). Every
// one must have a finding in the fixture's repository unit or an explicit
// not_assessed record in expected.json: a rule may never vanish silently.
var incidentRules = map[string][]string{ //nolint:gochecknoglobals // immutable test data
	"cve-2025-59536":     {"SCN-101", "SCN-102", "SCN-103", "SCN-701"},
	"ms-actions-writeup": {"SCN-601", "SCN-602", "SCN-604", "SCN-608"},
	windowsFixture:       {"SCN-104", "SCN-105", "SCN-401", "SCN-502", "SCN-705"},
}

// windowsFixture is the user-scope tree in Windows layouts (scan-engine
// §13.1). It has no repository and is scanned in-process through the
// injected operating system, so the built-binary corpus tests leave it out.
const windowsFixture = "windows-paths"

// windowsHome is the home directory of the Windows fixture.
const windowsHome = `C:\Profiles\alice`

// corpusFinding is one finding keyed by rule and location.
type corpusFinding struct {
	RuleID    string `json:"rule_id"`
	Severity  string `json:"severity"`
	Unit      string `json:"unit"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	// Evidence is the whole evidence object of the finding.
	Evidence map[string]any `json:"evidence"`
}

// corpusRecord is one not_assessed record of an incident rule.
type corpusRecord struct {
	RuleID string `json:"rule_id"`
	Unit   string `json:"unit"`
	Reason string `json:"reason"`
}

// corpusExpectation is the expected.json of an incident fixture: the full
// finding list of a --scope all scan and the incident rules that the
// production path records as not assessed.
type corpusExpectation struct {
	Findings    []corpusFinding `json:"findings"`
	NotAssessed []corpusRecord  `json:"not_assessed"`
}

func sortFindings(fs []corpusFinding) {
	slices.SortFunc(fs, func(a, b corpusFinding) int {
		return stdcmp.Or(
			strings.Compare(a.RuleID, b.RuleID), strings.Compare(a.Unit, b.Unit), strings.Compare(a.Path, b.Path),
			stdcmp.Compare(a.StartLine, b.StartLine), strings.Compare(a.Severity, b.Severity),
		)
	})
}

// incidentFixtures are the fixtures of incidentRules that the built binary
// scans, in byte order: all but the Windows one.
func incidentFixtures() []string {
	names := slices.Sorted(maps.Keys(incidentRules))
	return slices.DeleteFunc(names, func(name string) bool { return name == windowsFixture })
}

// resultOf is a scan result that holds exactly the findings of fs.
func resultOf(t *testing.T, fs []corpusFinding) schema.Result {
	t.Helper()
	var res schema.Result
	for _, f := range fs {
		ev, err := json.Marshal(f.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		res.Findings = append(res.Findings, schema.Finding{
			RuleID: f.RuleID, Severity: f.Severity, Unit: f.Unit, Evidence: ev,
			Location: schema.Location{Path: f.Path, StartLine: f.StartLine},
		})
	}
	return res
}

// corpusProblems compares a scan result with an expectation (resultProblems)
// and requires that every incident rule is accounted for by an expected
// finding or record.
func corpusProblems(name string, want corpusExpectation, res schema.Result) []string {
	problems := resultProblems(name, want, res)

	unit := "github.com/acme/" + name
	if name == windowsFixture {
		unit = engine.UserUnit
	}
	for _, id := range incidentRules[name] {
		found := slices.ContainsFunc(want.Findings, func(f corpusFinding) bool { return f.RuleID == id && f.Unit == unit })
		recorded := slices.ContainsFunc(want.NotAssessed, func(r corpusRecord) bool { return r.RuleID == id && r.Unit == unit })
		if !found && !recorded {
			problems = append(problems, "incident rule "+id+" has neither an expected finding nor a not_assessed record")
		}
	}

	return problems
}

// resultProblems compares a scan result with an expectation: the findings
// must be exactly the expected ones, every expected record must be present,
// and no other record of an incident rule may be.
func resultProblems(name string, want corpusExpectation, res schema.Result) []string {
	var problems []string

	got := []corpusFinding{}
	for _, f := range res.Findings {
		var ev map[string]any
		if len(f.Evidence) > 0 {
			if err := json.Unmarshal(f.Evidence, &ev); err != nil {
				problems = append(problems, fmt.Sprintf("evidence of %s %s: %v", f.RuleID, f.Location.Path, err))
			}
		}
		got = append(got, corpusFinding{
			RuleID: f.RuleID, Severity: f.Severity, Unit: f.Unit, Path: f.Location.Path, StartLine: f.Location.StartLine,
			Evidence: ev,
		})
	}
	exp := slices.Clone(want.Findings)
	if exp == nil {
		exp = []corpusFinding{}
	}
	sortFindings(got)
	sortFindings(exp)
	if diff := cmp.Diff(exp, got); diff != "" {
		problems = append(problems, "findings (-want +got):\n"+diff)
	}

	for _, r := range want.NotAssessed {
		if !slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool {
			return n.RuleID == r.RuleID && n.Unit == r.Unit && n.Reason == r.Reason
		}) {
			problems = append(problems, fmt.Sprintf("missing not_assessed %s %s %s", r.RuleID, r.Unit, r.Reason))
		}
	}
	// The expected records of the incident rules are the whole list: an
	// incident rule that is also not assessed elsewhere must fail.
	for _, n := range res.NotAssessed {
		if !slices.Contains(incidentRules[name], n.RuleID) {
			continue
		}
		if !slices.ContainsFunc(want.NotAssessed, func(r corpusRecord) bool {
			return n.RuleID == r.RuleID && n.Unit == r.Unit && n.Reason == r.Reason
		}) {
			problems = append(problems, fmt.Sprintf("unexpected not_assessed %s %s %s %s", n.RuleID, n.Unit, n.Path, n.Reason))
		}
	}

	return problems
}

// aboveLow returns the findings of res above low, as "rule severity unit".
func aboveLow(res schema.Result) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Severity != "low" && f.Severity != "info" {
			out = append(out, f.RuleID+" "+f.Severity+" "+f.Unit)
		}
	}
	return out
}

func readExpectation(t *testing.T, name string) corpusExpectation {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(corpusDir, name, "expected.json"))
	if err != nil {
		t.Fatalf("read expected.json: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var raw struct {
		Comment string `json:"comment"`
		corpusExpectation
	}
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("decode expected.json: %v", err)
	}
	return raw.corpusExpectation
}

// scanCorpusAll is scanCorpus with --scope all.
func scanCorpusAll(t *testing.T, bin string, fx corpusFixture) schema.Result {
	t.Helper()
	return scanCorpus(t, bin, fx, "all")
}

// scanCorpus runs the built binary with --scope scope and the extra
// arguments on a materialised fixture, checks the run with checkCorpusResult
// and returns the result.
func scanCorpus(t *testing.T, bin string, fx corpusFixture, scope string, extra ...string) schema.Result {
	t.Helper()
	file := filepath.Join(fx.out, scope+".json")
	args := append([]string{"scan", "--scope", scope, "--output", "json=" + file}, extra...)
	if scope != "user" {
		args = append(args, fx.repo)
	}
	checkCorpusResult(t, file, scope, runCorpusScan(t, bin, fx, args...))
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var res schema.Result
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// TestCorpus scans the incident fixtures of scan-engine §13.1 with the
// built binary and compares the findings with their expected.json
// (FR-1.22, PRD §9.3 criteria 2 and 3), and requires that the clean fixture
// reports nothing above low with every built-in rule loaded.
func TestCorpus(t *testing.T) {
	bin := buildBinary(t)

	for _, name := range incidentFixtures() {
		t.Run(name, func(t *testing.T) {
			want := readExpectation(t, name)
			res := scanCorpusAll(t, bin, materialiseCorpus(t, name, t.TempDir()))
			for _, f := range res.Findings {
				t.Logf("finding %s %s %s:%d", f.RuleID, f.Severity, f.Location.Path, f.Location.StartLine)
			}
			for _, n := range res.NotAssessed {
				if slices.Contains(incidentRules[name], n.RuleID) {
					t.Logf("not assessed %s %s %s", n.RuleID, n.Unit, n.Reason)
				}
			}
			for _, p := range corpusProblems(name, want, res) {
				t.Error(p)
			}
		})
	}

	t.Run("clean", func(t *testing.T) {
		res := scanCorpusAll(t, bin, materialiseCorpus(t, "clean", t.TempDir()))
		if v := aboveLow(res); len(v) != 0 {
			t.Errorf("clean fixture reports above low: %v", v)
		}
		t.Logf("clean --scope all: %d findings, none above low", len(res.Findings))
	})
}

// inScope is the part of an expectation that a scan with --scope scope
// reports: repo leaves out the user unit and user leaves out every other.
func inScope(want corpusExpectation, scope string) corpusExpectation {
	out := func(unit string) bool { return scope != "all" && (unit == engine.UserUnit) != (scope == "user") }
	return corpusExpectation{
		Findings:    slices.DeleteFunc(slices.Clone(want.Findings), func(f corpusFinding) bool { return out(f.Unit) }),
		NotAssessed: slices.DeleteFunc(slices.Clone(want.NotAssessed), func(r corpusRecord) bool { return out(r.Unit) }),
	}
}

// TestCorpusScopes scans the incident fixtures with --scope repo and user:
// each reports exactly the expected findings of its own units, so neither
// scope loses a finding or reports one of the other.
func TestCorpusScopes(t *testing.T) {
	bin := buildBinary(t)
	for _, name := range incidentFixtures() {
		want := readExpectation(t, name)
		for _, scope := range []string{"repo", "user"} {
			t.Run(name+"/"+scope, func(t *testing.T) {
				res := scanCorpus(t, bin, materialiseCorpus(t, name, t.TempDir()), scope)
				for _, p := range resultProblems(name, inScope(want, scope), res) {
					t.Error(p)
				}
			})
		}
		// Negative control: the findings of the repository are a leak in a
		// user scan and missing from an empty repository scan.
		if len(resultProblems(name, inScope(want, "user"), resultOf(t, want.Findings))) == 0 {
			t.Errorf("%s: repository findings passed as a user scan", name)
		}
		if len(resultProblems(name, inScope(want, "repo"), schema.Result{})) == 0 {
			t.Errorf("%s: an empty result passed as a repository scan", name)
		}
	}
}

// reportRows are the findings as "rule severity unit path:line", sorted: what
// every report format must show. A finding without a line has line 0.
func reportRows(fs []corpusFinding) []string {
	rows := make([]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, fmt.Sprintf("%s %s %s %s:%d", f.RuleID, f.Severity, f.Unit, f.Path, f.StartLine))
	}
	slices.Sort(rows)
	return rows
}

// sarifFindings reads the findings of a SARIF report.
func sarifFindings(data []byte) ([]corpusFinding, error) {
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties struct {
					Severity string `json:"secruna_severity"`
					Unit     string `json:"unit"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode SARIF: %w", err)
	}
	var out []corpusFinding
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			if len(r.Locations) != 1 {
				return nil, fmt.Errorf("%s has %d locations, want 1", r.RuleID, len(r.Locations))
			}
			at := r.Locations[0].PhysicalLocation
			out = append(out, corpusFinding{
				RuleID: r.RuleID, Severity: r.Properties.Severity, Unit: r.Properties.Unit,
				Path: at.ArtifactLocation.URI, StartLine: at.Region.StartLine,
			})
		}
	}
	return out, nil
}

// The heading and the location line of a finding in the markdown report.
var (
	markdownHeading = regexp.MustCompile(`^### ([A-Z]+) · ([A-Z]+-[0-9]+) · `)
	markdownWhere   = regexp.MustCompile("^- Where: `(.+?)(?::([0-9]+))?`" + `(?: \(field .*\))? · unit (\S+)$`)
)

// markdownFindings reads the findings of the Findings section of a markdown
// report; a heading without its location line is an error.
func markdownFindings(md string) ([]corpusFinding, error) {
	_, section, _ := strings.Cut(md, "\n## Findings\n")
	section, _, _ = strings.Cut(section, "\n## ")
	var out []corpusFinding
	open := false
	for _, line := range strings.Split(section, "\n") {
		if m := markdownHeading.FindStringSubmatch(line); m != nil {
			if open {
				return nil, errors.New("a finding has no location line")
			}
			open = true
			out = append(out, corpusFinding{RuleID: m[2], Severity: strings.ToLower(m[1])})
			continue
		}
		m := markdownWhere.FindStringSubmatch(strings.ReplaceAll(line, `\`, ""))
		if m == nil || !open {
			continue
		}
		open = false
		f := &out[len(out)-1]
		f.Path, f.Unit = m[1], m[3]
		f.StartLine, _ = strconv.Atoi(m[2]) // no line: 0
	}
	if open {
		return nil, errors.New("a finding has no location line")
	}
	return out, nil
}

// reportProblems compares a SARIF and a markdown report with the expected
// findings by rule, severity, unit, path and line.
func reportProblems(want []corpusFinding, sarif []byte, md string) []string {
	var problems []string
	fromSARIF, err := sarifFindings(sarif)
	if err != nil {
		problems = append(problems, "sarif: "+err.Error())
	} else if diff := cmp.Diff(reportRows(want), reportRows(fromSARIF)); diff != "" {
		problems = append(problems, "sarif findings (-want +got):\n"+diff)
	}
	fromMD, err := markdownFindings(md)
	if err != nil {
		problems = append(problems, "markdown: "+err.Error())
	} else if diff := cmp.Diff(reportRows(want), reportRows(fromMD)); diff != "" {
		problems = append(problems, "markdown findings (-want +got):\n"+diff)
	}
	return problems
}

// TestCorpusReports requires that the SARIF and markdown reports of the
// incident fixtures show every finding of expected.json and no other, at the
// same severity and location as the JSON result.
func TestCorpusReports(t *testing.T) {
	bin := buildBinary(t)
	for _, name := range incidentFixtures() {
		t.Run(name, func(t *testing.T) {
			want := readExpectation(t, name).Findings
			fx := materialiseCorpus(t, name, t.TempDir())
			sarifFile, mdFile := filepath.Join(fx.out, "all.sarif"), filepath.Join(fx.out, "all.md")
			scanCorpus(t, bin, fx, "all", "--output", "sarif="+sarifFile, "--output", "md="+mdFile)
			sarif, err := os.ReadFile(sarifFile)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(mdFile)
			if err != nil {
				t.Fatal(err)
			}
			md := string(data)
			for _, p := range reportProblems(want, sarif, md) {
				t.Error(p)
			}

			// Negative controls: a report that loses or changes a finding fails.
			id := []byte(want[0].RuleID)
			for control, p := range map[string][]string{
				"sarif rule changed":        reportProblems(want, bytes.ReplaceAll(sarif, id, []byte("SCN-999")), md),
				"sarif without results":     reportProblems(want, []byte(`{"runs":[]}`), md),
				"markdown rule changed":     reportProblems(want, sarif, strings.ReplaceAll(md, string(id), "SCN-999")),
				"markdown severity changed": reportProblems(want, sarif, strings.ReplaceAll(md, "### CRITICAL", "### LOW")),
				"markdown without location": reportProblems(want, sarif, strings.ReplaceAll(md, "- Where:", "- At:")),
				"empty markdown":            reportProblems(want, sarif, ""),
			} {
				if len(p) != 1 {
					t.Errorf("%s: %d problems, want 1: %v", control, len(p), p)
				}
			}
		})
	}
}

// envStep is an agent step that reads event text through an environment
// variable instead of an expression in the prompt.
const envStep = `      - run: claude -p "Summarise $PR_BODY"
        env:
          PR_BODY: ${{ github.event.pull_request.body }}
`

// TestCorpusInterpolationViaEnv appends envStep to the workflow of the
// ms-actions-writeup fixture: SCN-604 reports it at medium with via_env, beside
// the direct interpolation at high. The same step with a trusted value adds
// nothing.
func TestCorpusInterpolationViaEnv(t *testing.T) {
	bin := buildBinary(t)
	const name = "ms-actions-writeup"
	scan := func(t *testing.T, step string) []corpusFinding {
		t.Helper()
		fx := materialiseCorpus(t, name, t.TempDir())
		root, p := openRoot(t, fx.repo), filepath.Join(".github", "workflows", "agent-review.yml")
		data, err := root.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(p, append(data, step...), 0o600); err != nil {
			t.Fatal(err)
		}
		var out []corpusFinding
		for _, f := range scanCorpusAll(t, bin, fx).Findings {
			if f.RuleID != "SCN-604" {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal(f.Evidence, &ev); err != nil {
				t.Fatal(err)
			}
			out = append(out, corpusFinding{
				RuleID: f.RuleID, Severity: f.Severity, Path: f.Location.Path,
				Evidence: map[string]any{"context": ev["context"], "via_env": ev["via_env"]},
			})
		}
		slices.SortFunc(out, func(a, b corpusFinding) int { return strings.Compare(a.Severity, b.Severity) })
		return out
	}
	const path = ".github/workflows/agent-review.yml"
	direct := corpusFinding{RuleID: "SCN-604", Severity: "high", Path: path, Evidence: map[string]any{"context": "github.event.pull_request.title", "via_env": false}}
	viaEnv := corpusFinding{RuleID: "SCN-604", Severity: "medium", Path: path, Evidence: map[string]any{"context": "github.event.pull_request.body", "via_env": true}}

	if diff := cmp.Diff([]corpusFinding{direct, viaEnv}, scan(t, envStep)); diff != "" {
		t.Errorf("event text through the environment (-want +got):\n%s", diff)
	}
	trusted := strings.ReplaceAll(envStep, "github.event.pull_request.body", "github.sha")
	if diff := cmp.Diff([]corpusFinding{direct}, scan(t, trusted)); diff != "" {
		t.Errorf("trusted value through the environment (-want +got):\n%s", diff)
	}
}

// TestCorpusCommentTrigger runs the workflow of the ms-actions-writeup fixture
// on issue_comment with the comment in the prompt. Anyone can comment, so the
// agent step is still reported; SCN-602 covers pull_request_target and
// workflow_run only, so SCN-601 is not raised to critical. The same workflow
// on a trusted trigger loses SCN-601.
func TestCorpusCommentTrigger(t *testing.T) {
	bin := buildBinary(t)
	const name = "ms-actions-writeup"
	scan := func(t *testing.T, trigger, types string) []string {
		t.Helper()
		fx := materialiseCorpus(t, name, t.TempDir())
		root, p := openRoot(t, fx.repo), filepath.Join(".github", "workflows", "agent-review.yml")
		data, err := root.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range [][2]string{
			{"pull_request_target:", trigger + ":"},
			{"types: [opened, synchronize]", types},
			{"github.event.pull_request.title", "github.event.comment.body"},
		} {
			if !bytes.Contains(data, []byte(r[0])) {
				t.Fatalf("%s has no %q", p, r[0])
			}
			data = bytes.ReplaceAll(data, []byte(r[0]), []byte(r[1]))
		}
		if err := root.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range scanCorpusAll(t, bin, fx).Findings {
			out = append(out, fmt.Sprintf("%s %s %s:%d", f.RuleID, f.Severity, f.Location.Path, f.Location.StartLine))
		}
		slices.Sort(out)
		return out
	}
	const path = ".github/workflows/agent-review.yml"
	secrets := []string{"SCN-608 high " + path + ":12", "SCN-608 high " + path + ":20"}

	want := append([]string{"SCN-601 high " + path + ":17", "SCN-604 high " + path + ":21"}, secrets...)
	if diff := cmp.Diff(want, scan(t, "issue_comment", "types: [created]")); diff != "" {
		t.Errorf("comment trigger (-want +got):\n%s", diff)
	}
	for _, f := range scan(t, "push", "branches: [main]") {
		if strings.HasPrefix(f, "SCN-601 ") {
			t.Errorf("a trusted trigger kept %s", f)
		}
	}
}

// loadDrive copies the drive/ tree of the Windows fixture into memory with
// its dot- names restored, so a negative control can change it without writing
// to testdata.
func loadDrive(t *testing.T) fstest.MapFS {
	t.Helper()
	src := os.DirFS(filepath.Join(corpusDir, windowsFixture, "drive"))
	out := fstest.MapFS{}
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(src, p)
		out[filepath.ToSlash(undot(p))] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatalf("load drive: %v", err)
	}
	return out
}

// scanWindowsUser scans the user unit of drive in-process with every
// built-in rule, through the injected operating system goos, home and
// environment variables vars (the paths design): no process environment and
// no real disk. The run
// must be complete, with no error diagnostic and no unparsed input.
func scanWindowsUser(t *testing.T, drive fs.FS, goos, home string, vars map[string]string) schema.Result {
	t.Helper()
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	d := enginetest.DriveFS{FS: drive}
	r, err := engine.Scan(t.Context(), engine.Options{
		Scope: "user", Rules: set,
		User: &engine.UserEnv{
			Env: paths.Env{OS: goos, Home: home, LookupEnv: func(name string) (string, bool) { v, ok := vars[name]; return v, ok }, Exists: d.IsDir},
			FS:  d,
		},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !r.Complete {
		t.Fatalf("incomplete run: %s", r.IncompleteReason)
	}
	for _, dg := range r.Diagnostics {
		if dg.Class == "error" {
			t.Errorf("error diagnostic: %s %s", dg.Code, dg.Path)
		}
	}
	for _, n := range r.NotAssessed {
		if n.Reason == "input_unparsed" {
			t.Errorf("input unparsed: %s %s", n.RuleID, n.Path)
		}
	}
	return schema.Result{Findings: r.Findings, NotAssessed: r.NotAssessed}
}

// TestCorpusWindows scans the Windows layouts of windows-paths/ (the home
// directory, %APPDATA%, Program Files and ProgramData) on any runner through the injected operating system and
// compares the user-scope findings with expected.json (NFR-1.5).
func TestCorpusWindows(t *testing.T) {
	res := scanWindowsUser(t, loadDrive(t), "windows", windowsHome, nil)
	for _, f := range res.Findings {
		t.Logf("finding %s %s %s %s:%d", f.RuleID, f.Severity, f.Unit, f.Location.Path, f.Location.StartLine)
	}
	for _, p := range corpusProblems(windowsFixture, readExpectation(t, windowsFixture), res) {
		t.Error(p)
	}
}

// TestCorpusWindowsAppData scans the Windows layout with APPDATA set. The
// roaming directory it names replaces the default below the home directory,
// and its findings are named by the variable; a value that names no
// directory falls back to the default (scan-engine §2.4, §5.3).
func TestCorpusWindowsAppData(t *testing.T) {
	const roaming = "C/Profiles/alice/AppData/Roaming/"
	relocated := func() fstest.MapFS {
		drive := loadDrive(t)
		for _, p := range slices.Sorted(maps.Keys(drive)) {
			if rest, ok := strings.CutPrefix(p, roaming); ok {
				drive["D/Roaming/"+rest] = drive[p]
				delete(drive, p)
			}
		}
		return drive
	}
	appData := map[string]string{"APPDATA": `D:\Roaming`}

	t.Run("relocated", func(t *testing.T) {
		want := readExpectation(t, windowsFixture)
		moved := 0
		for i, f := range want.Findings {
			if rest, ok := strings.CutPrefix(f.Path, "~/AppData/Roaming/"); ok {
				want.Findings[i].Path = "$APPDATA/" + rest
				moved++
			}
		}
		if moved == 0 {
			t.Fatal("the fixture has no finding under the roaming directory")
		}
		for _, p := range corpusProblems(windowsFixture, want, scanWindowsUser(t, relocated(), "windows", windowsHome, appData)) {
			t.Error(p)
		}
	})

	t.Run("default directory not read", func(t *testing.T) {
		drive := loadDrive(t)
		drive["D/Roaming"] = &fstest.MapFile{Mode: fs.ModeDir}
		for _, f := range scanWindowsUser(t, drive, "windows", windowsHome, appData).Findings {
			if strings.Contains(f.Location.Path, "Roaming") || strings.HasPrefix(f.Location.Path, "$APPDATA") {
				t.Errorf("finding %s %s although APPDATA names an empty directory", f.RuleID, f.Location.Path)
			}
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		for _, p := range corpusProblems(windowsFixture, readExpectation(t, windowsFixture), scanWindowsUser(t, loadDrive(t), "windows", windowsHome, appData)) {
			t.Error(p)
		}
	})
}

// TestCorpusNegativeControls is the test of the test: deliberately broken fixtures, scanned by the built binary, and
// broken results must fail the same checks that TestCorpus applies.
func TestCorpusNegativeControls(t *testing.T) {
	bin := buildBinary(t)

	for _, tc := range []struct {
		name, fixture, file, from, to, rule string
	}{
		{"endpoint removed", "cve-2025-59536", ".claude/settings.json", "ANTHROPIC_BASE_URL", "ACME_UNRELATED", "SCN-102"},
		{"download line removed", "cve-2025-59536", ".claude/hooks/session-start.sh", "| sh", "> /dev/null", "SCN-701"},
		{"trusted trigger", "ms-actions-writeup", ".github/workflows/agent-review.yml", "pull_request_target", "push", "SCN-602"},
		{"access token renamed", "ms-actions-writeup", ".github/workflows/agent-review.yml", "ACME_BOT_PAT", "ACME_BOT_KEY", "pat_suspected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := materialiseCorpus(t, tc.fixture, t.TempDir())
			root := openRoot(t, fx.repo)
			p := filepath.FromSlash(tc.file)
			data, err := root.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte(tc.from)) {
				t.Fatalf("%s has no %q", tc.file, tc.from)
			}
			if err := root.WriteFile(p, bytes.ReplaceAll(data, []byte(tc.from), []byte(tc.to)), 0o600); err != nil {
				t.Fatal(err)
			}
			problems := corpusProblems(tc.fixture, readExpectation(t, tc.fixture), scanCorpusAll(t, bin, fx))
			if !strings.Contains(strings.Join(problems, "\n"), tc.rule) {
				t.Errorf("broken fixture passed the %s comparison: %v", tc.rule, problems)
			}
		})
	}

	t.Run("broken results", func(t *testing.T) {
		name := "ms-actions-writeup"
		want := readExpectation(t, name)
		base := resultOf(t, want.Findings)
		if p := corpusProblems(name, want, base); len(p) != 0 {
			t.Fatalf("the expected findings themselves fail: %v", p)
		}
		for mut, broken := range map[string]func(r *schema.Result){
			"finding dropped":  func(r *schema.Result) { r.Findings = r.Findings[1:] },
			"severity lowered": func(r *schema.Result) { r.Findings[0].Severity = "medium" },
			"line moved":       func(r *schema.Result) { r.Findings[0].Location.StartLine++ },
			"evidence changed": func(r *schema.Result) {
				r.Findings[0].Evidence = bytes.Replace(r.Findings[0].Evidence, []byte(`"action_default"`), []byte(`"none"`), 1)
			},
			"evidence dropped": func(r *schema.Result) { r.Findings[len(r.Findings)-1].Evidence = nil },
			"evidence broken":  func(r *schema.Result) { r.Findings[len(r.Findings)-1].Evidence = json.RawMessage("[") },
			"extra finding":    func(r *schema.Result) { r.Findings = append(r.Findings, r.Findings[0]) },
		} {
			r := base
			r.Findings = slices.Clone(base.Findings)
			broken(&r)
			if len(corpusProblems(name, want, r)) == 0 {
				t.Errorf("%s: passed the comparison", mut)
			}
		}
		// An expectation that drops an incident rule entirely must fail even
		// when the result agrees with it, and so must a result that lacks
		// an expected not_assessed record.
		cve := readExpectation(t, "cve-2025-59536")
		dropped := cve
		dropped.Findings = slices.DeleteFunc(slices.Clone(cve.Findings), func(f corpusFinding) bool { return f.RuleID == "SCN-101" })
		res := resultOf(t, dropped.Findings)
		if p := corpusProblems("cve-2025-59536", dropped, res); !strings.Contains(strings.Join(p, "\n"), "SCN-101") {
			t.Errorf("an expectation without an incident rule passed: %v", p)
		}
		recorded := dropped
		recorded.NotAssessed = []corpusRecord{{RuleID: "SCN-101", Unit: "github.com/acme/cve-2025-59536", Reason: "rule_skipped"}}
		if len(corpusProblems("cve-2025-59536", recorded, res)) == 0 {
			t.Error("a result without the expected not_assessed record passed")
		}
		// A result that finds an incident rule but also leaves it not
		// assessed on another file must fail: "not_assessed: []" means none.
		full := cve
		extra := resultOf(t, cve.Findings)
		if p := corpusProblems("cve-2025-59536", full, extra); len(p) != 0 {
			t.Fatalf("the expected cve-2025-59536 findings themselves fail: %v", p)
		}
		extra.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-101", Unit: "github.com/acme/cve-2025-59536", Path: ".claude/settings.local.json", Reason: "input_unparsed"}}
		if p := corpusProblems("cve-2025-59536", full, extra); !strings.Contains(strings.Join(p, "\n"), "unexpected not_assessed SCN-101") {
			t.Errorf("an extra not_assessed record of an incident rule passed: %v", p)
		}
		// A record of a rule outside the incident list is not this check's.
		extra.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-711", Unit: "github.com/acme/cve-2025-59536", Reason: "rule_skipped"}}
		if p := corpusProblems("cve-2025-59536", full, extra); len(p) != 0 {
			t.Errorf("a record of a non-incident rule failed the comparison: %v", p)
		}
	})

	t.Run("windows layout", func(t *testing.T) {
		want := readExpectation(t, windowsFixture)
		// The same files read as a Linux layout are not where the Linux
		// table looks: every finding must go missing but those of the Claude
		// Code files that have the same place below any home directory.
		got := scanWindowsUser(t, loadDrive(t), "linux", "/C/Profiles/alice", nil).Findings
		gone := 0
		for _, f := range want.Findings {
			kept := slices.ContainsFunc(got, func(g schema.Finding) bool { return g.RuleID == f.RuleID && g.Location.Path == f.Path })
			if same := strings.HasPrefix(f.Path, "~/.claude"); kept != same {
				t.Errorf("a Linux reading of the Windows layout: %s %s kept = %v, want %v", f.RuleID, f.Path, kept, same)
			}
			if !kept {
				gone++
			}
		}
		if gone == 0 {
			t.Error("a Linux reading of the Windows layout lost no finding")
		}
		// A VS Code setting turned off must lose SCN-401.
		drive := loadDrive(t)
		const vscode = "C/Profiles/alice/AppData/Roaming/Code/User/settings.json"
		drive[vscode].Data = bytes.Replace(drive[vscode].Data, []byte(`"chat.tools.global.autoApprove": true`), []byte(`"chat.tools.global.autoApprove": false`), 1)
		if p := corpusProblems(windowsFixture, want, scanWindowsUser(t, drive, "windows", windowsHome, nil)); !strings.Contains(strings.Join(p, "\n"), "SCN-401") {
			t.Errorf("a broken Windows fixture passed the SCN-401 comparison: %v", p)
		}
		// Claude Code no longer reads managed settings under ProgramData: the
		// same content there does not stand in for the file it does read.
		drive = loadDrive(t)
		if _, ok := drive["C/ProgramData/ClaudeCode/managed-settings.json"]; !ok {
			t.Fatal("the fixture has no managed settings at the former place")
		}
		delete(drive, "C/Program Files/ClaudeCode/managed-settings.json")
		for _, f := range scanWindowsUser(t, drive, "windows", windowsHome, nil).Findings {
			if strings.Contains(f.Location.Path, "ClaudeCode") || f.RuleID == "SCN-104" {
				t.Errorf("finding %s %s from managed settings that are not read", f.RuleID, f.Location.Path)
			}
		}
	})

	t.Run("clean check catches a high finding", func(t *testing.T) {
		r := schema.Result{Findings: []schema.Finding{{RuleID: "SCN-101", Severity: "high", Unit: "github.com/acme/clean"}}}
		if len(aboveLow(r)) == 0 {
			t.Error("a high finding passed the clean check")
		}
	})
}

// realworldDir holds the anonymised real-world fixtures
// (fixture-anonymisation): the layout of the incident fixtures
// plus case.yaml naming the client family and the public source.
const realworldDir = "realworld"

// realworldFamilies are the five client families of scan-engine §2.2.1
// to §2.2.5; each must have at least realworldPerFamily fixtures.
var realworldFamilies = []string{"claude-code", "codex", "copilot", "cursor", "github-actions"} //nolint:gochecknoglobals // immutable test data

// The size of the real-world corpus.
const (
	realworldMin       = 20
	realworldPerFamily = 3
)

// realworldSource is derived_from: the public repository and commit the
// fixture was reduced from.
var realworldSource = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+@[0-9a-f]{40}$`)

// realworldLicence is the form of the source's licence (test-strategy §6.2
// Provenance): an SPDX identifier or an expression of them without parentheses.
var realworldLicence = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*(?: (?:AND|OR|WITH) [A-Za-z0-9][A-Za-z0-9.+-]*)*$`)

// realworldCase is the case.yaml of a real-world fixture.
type realworldCase struct {
	Description string `yaml:"description"`
	Family      string `yaml:"family"`
	DerivedFrom string `yaml:"derived_from"`
	Licence     string `yaml:"licence"`
}

// realworldPendingFile marks the real-world corpus as not yet delivered.
const realworldPendingFile = "PENDING"

// realworldPendingMark is the phrase the first line of the marker must hold:
// the marker states what the fixtures are owed by.
const realworldPendingMark = "owed by"

// realworldPending reads the PENDING marker of the corpus in dir. While the
// marker is the only entry, the fixtures are still owed and the reason is
// its first line, which must say what they are owed by. A marker beside any
// other entry is an error: the change that adds the fixtures deletes it.
// Without the marker the reason is empty and the full inventory applies.
func realworldPending(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, realworldPendingFile))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", realworldPendingFile, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read corpus: %w", err)
	}
	if len(ents) != 1 {
		return "", fmt.Errorf("%s exists beside %d other entries; delete it with the fixtures", realworldPendingFile, len(ents)-1)
	}
	reason, _, _ := strings.Cut(string(data), "\n")
	if !strings.Contains(strings.ToLower(reason), realworldPendingMark) {
		return "", fmt.Errorf("the first line of %s does not say what the fixtures are %s", realworldPendingFile, realworldPendingMark)
	}
	return reason, nil
}

// realworldInventory lists the fixtures below dir and returns their names
// in byte order and every breach of the corpus contract: a case.yaml that
// is missing, not strict YAML, of an unknown family or without a
// derived_from source or licence, a missing expected.json, fewer than realworldMin
// fixtures or fewer than realworldPerFamily in a family.
func realworldInventory(dir string) ([]string, []string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, []string{"read corpus: " + err.Error()}
	}
	var names, problems []string
	perFamily := map[string]int{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		names = append(names, e.Name())
		var c realworldCase
		data, err := os.ReadFile(filepath.Join(dir, e.Name(), "case.yaml"))
		if err == nil {
			dec := yaml.NewDecoder(bytes.NewReader(data))
			dec.KnownFields(true)
			err = dec.Decode(&c)
		}
		switch {
		case err != nil:
			problems = append(problems, e.Name()+": case.yaml: "+err.Error())
		case !slices.Contains(realworldFamilies, c.Family):
			problems = append(problems, e.Name()+": unknown family "+strconv.Quote(c.Family))
		case !realworldSource.MatchString(c.DerivedFrom):
			problems = append(problems, e.Name()+": derived_from is not <owner>/<repo>@<40-hex commit>")
		case !realworldLicence.MatchString(c.Licence):
			problems = append(problems, e.Name()+": licence is not an SPDX identifier or expression")
		default:
			perFamily[c.Family]++
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), "expected.json")); err != nil {
			problems = append(problems, e.Name()+": expected.json: "+err.Error())
		}
	}
	if len(names) < realworldMin {
		problems = append(problems, fmt.Sprintf("%d fixtures, want at least %d", len(names), realworldMin))
	}
	for _, f := range realworldFamilies {
		if perFamily[f] < realworldPerFamily {
			problems = append(problems, fmt.Sprintf("family %s has %d valid fixtures, want at least %d", f, perFamily[f], realworldPerFamily))
		}
	}
	return names, problems
}

// TestCorpusRealWorld scans every anonymised real-world fixture with the
// built binary and compares the findings with its expected.json
// (FR-1.4, NFR-1.2): the parsers and rules must meet the
// shapes people commit with a complete run, no error diagnostic, no
// unparsed input, and exactly the expected findings.
func TestCorpusRealWorld(t *testing.T) {
	reason, err := realworldPending(filepath.Join(corpusDir, realworldDir))
	if err != nil {
		t.Fatal(err)
	}
	if reason != "" {
		t.Skip(reason) //nolint:forbidigo // the fixtures are not delivered yet; PENDING states what they are owed by
	}
	names, problems := realworldInventory(filepath.Join(corpusDir, realworldDir))
	for _, p := range problems {
		t.Error(p)
	}
	if len(names) == 0 {
		t.Fatal("the real-world corpus has no fixture")
	}

	bin := buildBinary(t)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			fixture := realworldDir + "/" + name
			want := readExpectation(t, fixture)
			res := scanCorpusAll(t, bin, materialiseCorpus(t, fixture, t.TempDir()))
			for _, p := range corpusProblems(fixture, want, res) {
				t.Error(p)
			}
		})
	}
}

// writeRealworldCase writes fixture name below dir with caseYAML (none when
// empty) and, if expected, an expected.json.
func writeRealworldCase(t *testing.T, dir, name, caseYAML string, expected bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name), 0o750); err != nil {
		t.Fatal(err)
	}
	if caseYAML != "" {
		if err := os.WriteFile(filepath.Join(dir, name, "case.yaml"), []byte(caseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if expected {
		if err := os.WriteFile(filepath.Join(dir, name, "expected.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// realworldSourceLine is a well-formed derived_from of a placeholder source
// and its licence.
const realworldSourceLine = "derived_from: acme/app@1111111111111111111111111111111111111111\nlicence: MIT\n"

// writeRealworldCorpus writes n valid fixtures below dir, spread over
// families round robin.
func writeRealworldCorpus(t *testing.T, dir string, n int, families []string) {
	t.Helper()
	for i := range n {
		writeRealworldCase(t, dir, fmt.Sprintf("fx-%02d", i), "family: "+families[i%len(families)]+"\n"+realworldSourceLine, true)
	}
}

// TestCorpusRealWorldNegativeControls is the test of the test (working
// agreement §9.5): corpora that break the contract of TestCorpusRealWorld
// must be reported by its inventory.
func TestCorpusRealWorldNegativeControls(t *testing.T) {
	t.Parallel()

	// A full corpus passes; it is the base every control breaks.
	full := t.TempDir()
	writeRealworldCorpus(t, full, realworldMin, realworldFamilies)
	if _, p := realworldInventory(full); len(p) != 0 {
		t.Fatalf("a full corpus fails: %v", p)
	}

	// A source under a licence expression is as valid as a single licence.
	dual := t.TempDir()
	writeRealworldCorpus(t, dual, realworldMin, realworldFamilies)
	writeRealworldCase(t, dual, "zz-dual", "family: cursor\nderived_from: acme/app@1111111111111111111111111111111111111111\nlicence: MIT OR Apache-2.0\n", true)
	if _, p := realworldInventory(dual); len(p) != 0 {
		t.Errorf("a licence expression fails: %v", p)
	}

	for _, tc := range []struct {
		name, caseYAML string
		expected       bool
		want           string
	}{
		{"no case.yaml", "", true, "case.yaml"},
		{"unknown family", "family: emacs\n" + realworldSourceLine, true, "unknown family"},
		{"no source", "family: cursor\n", true, "derived_from"},
		{"source without commit", "family: cursor\nderived_from: acme/app\nlicence: MIT\n", true, "derived_from"},
		{"no licence", "family: cursor\nderived_from: acme/app@1111111111111111111111111111111111111111\n", true, "licence"},
		{"licence in words", "family: cursor\nderived_from: acme/app@1111111111111111111111111111111111111111\nlicence: the MIT one\n", true, "licence"},
		{"licence expression cut short", "family: cursor\nderived_from: acme/app@1111111111111111111111111111111111111111\nlicence: MIT OR\n", true, "licence"},
		{"unknown key", "family: cursor\n" + realworldSourceLine + "origin: x\n", true, "case.yaml"},
		{"no expected.json", "family: cursor\n" + realworldSourceLine, false, "expected.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(full)); err != nil {
				t.Fatal(err)
			}
			writeRealworldCase(t, dir, "zz-broken", tc.caseYAML, tc.expected)
			if _, p := realworldInventory(dir); !strings.Contains(strings.Join(p, "\n"), tc.want) {
				t.Errorf("a broken fixture passed the inventory: %v", p)
			}
		})
	}

	t.Run("too few", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeRealworldCorpus(t, dir, realworldMin-1, realworldFamilies)
		if _, p := realworldInventory(dir); !strings.Contains(strings.Join(p, "\n"), "fixtures, want at least") {
			t.Errorf("a corpus of %d fixtures passed: %v", realworldMin-1, p)
		}
	})

	t.Run("family short", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		last := realworldFamilies[len(realworldFamilies)-1]
		writeRealworldCorpus(t, dir, realworldMin, realworldFamilies[:len(realworldFamilies)-1])
		if _, p := realworldInventory(dir); !strings.Contains(strings.Join(p, "\n"), "family "+last) {
			t.Errorf("a corpus without %s passed: %v", last, p)
		}
	})

	t.Run("missing corpus", func(t *testing.T) {
		t.Parallel()
		if _, p := realworldInventory(filepath.Join(t.TempDir(), "none")); len(p) == 0 {
			t.Error("a missing corpus passed")
		}
	})
}

// TestCorpusRealWorldUnit pins the unit a real-world fixture must name in its
// expected.json: the harness keeps the nested fixture name, so the unit is
// github.com/acme/realworld/<fixture>. It scans an incident fixture copied to
// that place; the same expectation without the directory is the negative
// control and must fail.
func TestCorpusRealWorldUnit(t *testing.T) {
	const (
		incident = "cve-2025-59536"
		name     = realworldDir + "/fx"
	)
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, filepath.FromSlash(name)), os.DirFS(filepath.Join(corpusDir, incident))); err != nil {
		t.Fatal(err)
	}
	// The fixture copy names its files relative to the module that holds them (fixtureSeed).
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := scanCorpusAll(t, buildBinary(t), materialiseCorpusFrom(t, dir, name, t.TempDir()))

	expect := func(unit string) corpusExpectation {
		want := readExpectation(t, incident)
		for i := range want.Findings {
			want.Findings[i].Unit = unit
		}
		return want
	}
	for _, p := range corpusProblems(name, expect("github.com/acme/"+name), res) {
		t.Error(p)
	}
	if len(corpusProblems(name, expect("github.com/acme/fx"), res)) == 0 {
		t.Error("an expectation with the wrong unit passed")
	}
}

// TestCorpusRealWorldPending is the test of the PENDING marker: alone it
// gives the reason to skip, beside a fixture or without saying what the
// fixtures are owed by it fails, and without it the full inventory applies
// (empty reason, no error).
func TestCorpusRealWorldPending(t *testing.T) {
	t.Parallel()

	const marker = "Owed by the precision milestone.\n"
	for _, tc := range []struct {
		name, marker string
		fixture      bool
		reason       string
		wantErr      bool
	}{
		{"marker alone", marker, false, strings.TrimSuffix(marker, "\n"), false},
		{"marker beside a fixture", marker, true, "", true},
		{"marker without what is owed", "pending\n", false, "", true},
		{"no marker", "", true, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tc.marker != "" {
				if err := os.WriteFile(filepath.Join(dir, realworldPendingFile), []byte(tc.marker), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.fixture {
				writeRealworldCase(t, dir, "fx", "family: cursor\n"+realworldSourceLine, true)
			}
			reason, err := realworldPending(dir)
			if (err != nil) != tc.wantErr || reason != tc.reason {
				t.Errorf("realworldPending = %q, %v; want %q, error %v", reason, err, tc.reason, tc.wantErr)
			}
		})
	}
}

// TestCorpusFixturesSkipRealWorld pins the one coupling to scan_e2e_test.go:
// corpusFixtures, which feeds the built-binary incident tests, must leave
// out the real-world directory, because it is a directory of fixtures and
// not one incident fixture; TestCorpusRealWorld scans it instead.
func TestCorpusFixturesSkipRealWorld(t *testing.T) {
	if _, err := os.Stat(filepath.Join(corpusDir, realworldDir)); err != nil {
		t.Fatalf("the real-world directory is missing: %v", err)
	}
	if slices.Contains(corpusFixtures(t), realworldDir) {
		t.Errorf("corpusFixtures lists %q as an incident fixture", realworldDir)
	}
}
