// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	stdcmp "cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// sharedFingerprint is the fingerprint of the SCN-501 literal-secret
// finding that every user fixture carries: the same file and key on every
// device give the same fingerprint (scan-engine §5.5).
const sharedFingerprint = "sha256:074586ab62478a7d2ddf4cb706036b2cf80932ab46175c87d4eb30ddaa9d349a"

// userFixture describes one --scope user result of the merge tests.
type userFixture struct {
	host         string // run.host; "" for a deterministic result without one
	unit         string // the unit id; "" is "user"
	rulesVersion string // "" is 2026.11
	mode         string // "" is local
}

// TestMergeFindingIDMatchesSpec: the finding id the merge gives a renamed
// unit is the id of scan-engine §5.1, checked against the worked examples
// of §5.5 (the table the engine's own fingerprint test copies), so the
// merge cannot drift from the engine's ids unnoticed.
func TestMergeFindingIDMatchesSpec(t *testing.T) {
	t.Parallel()

	worked := []struct{ unit, fingerprint, id string }{
		{"github.com/acme/app", sharedFingerprint, "f_9a9d75b556da"},
		{"github.com/acme/app", "sha256:88f95cc242076023ec7b9aa8a5586bd034b306d6f24f8bbaa32be0ce44b5cf1d", "f_42a54f365153"},
		{"user", "sha256:6a21dd097845cc44e073897f49071f170a50c54f2616a4dae9f5dba106f0486d", "f_dbc2fc9e0ef3"},
		{"github.com/acme/app", "sha256:da901a5d6736984362ef54bbc4a096dead4598df19272031dbf437b3350e715d", "f_b9e6bb77d625"},
		{"github.com/acme/app", "sha256:5ea93d62a06245a7c7f06f1b94742fe57dfac0cc4c7cc7c21c88ecd68a91ad13", "f_9feb5afb06ea"},
	}
	for _, w := range worked {
		if got := mergeFindingID(w.unit, w.fingerprint); got != w.id {
			t.Errorf("finding id of %s in unit %s = %s, want %s (scan-engine §5.5)", w.fingerprint, w.unit, got, w.id)
		}
	}
}

// userResult assembles a --scope user result: one secret finding, one
// suppressed finding, one hidden finding, one baselined finding, one
// client and one not-assessed entry, serialised and checked against the
// schema by RenderJSON.
func userResult(t testing.TB, fx userFixture) []byte {
	t.Helper()

	unit := stdcmp.Or(fx.unit, "user")
	yes := true
	finding := schema.Finding{
		ID: mergeFindingID(unit, sharedFingerprint), RuleID: "SCN-501", RuleVersion: 1,
		Severity: "high", Confidence: "high", Title: "Literal secret in MCP server configuration",
		Message: "fixture finding", Target: "mcp", ASI: []string{"ASI03"}, Unit: unit,
		Location: schema.Location{Path: "/home/alice/.claude.json", Key: "/mcpServers/acme-tracker/env/ACME_TOKEN", KeyFormat: "json_pointer"},
		Scope:    "user", Evidence: json.RawMessage(`{}`), References: []string{},
		Fingerprint: sharedFingerprint, CountsForFailOn: &yes,
	}
	suppressed := finding
	suppressed.ID = mergeFindingID(unit, "sha256:"+strings.Repeat("1", 64))
	suppressed.Fingerprint = "sha256:" + strings.Repeat("1", 64)
	suppressed.RuleID, suppressed.Severity, suppressed.CountsForFailOn = "SCN-702", "medium", nil
	suppressed.Location = schema.Location{Path: "/home/alice/.zshrc", StartLine: 3}

	in := Input{
		Tool: Tool{
			Version: "0.1.0", RulesVersion: stdcmp.Or(fx.rulesVersion, "2026.11"), RulesCount: 45,
			Feed: Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"},
		},
		Run: Run{
			Scope: "user", Mode: stdcmp.Or(fx.mode, "local"), Deterministic: fx.host == "", Complete: true,
			FilesExamined: 3, FailOn: "high", ExitCode: 1, OS: "linux", Flags: []string{"--scope=user"}, Host: fx.host,
		},
		Units:       []Unit{{ID: unit, Kind: "user", FilesExamined: 3, GitIndex: "not_applicable"}},
		Findings:    []schema.Finding{finding},
		Suppressed:  []schema.Suppressed{{Finding: suppressed, Suppression: schema.Suppression{Rule: "SCN-702", Unit: unit, Reason: "alias reviewed", Source: "secruna.yaml"}}},
		NotAssessed: []schema.NotAssessed{{RuleID: "SCN-801", Unit: unit, Reason: "input_unparsed"}},
		Diagnostics: []schema.Diagnostic{{Code: "parse_error", Class: "warning", Unit: unit, Path: "/home/alice/.codex/config.toml", Message: "does not parse"}},
		Rules:       []RuleInfo{{ID: "SCN-501", ASI: []string{"ASI03"}}, {ID: "SCN-702", ASI: []string{"ASI02"}}, {ID: "SCN-801", ASI: []string{"ASI04"}}},
		ConfigFiles: []ConfigFile{{Unit: unit, Client: "claude-code", Scope: "user", Path: "/home/alice/.claude.json"}},
		ConfigRoots: []ConfigRoot{{Client: "claude-code", Root: "/home/alice/.claude", Active: true}},
		Paths:       PathMap{Home: "/home/alice"},
		Hidden:      1,
	}

	res, err := Assemble(in)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	res.Baselined = json.RawMessage(`{"count":1,"by_severity":{"critical":0,"high":0,"medium":0,"low":1,"info":0}}`)

	var sum map[string]any
	if err := json.Unmarshal(res.Summary, &sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}

	sum["baselined"] = 1
	if res.Summary, err = json.Marshal(sum); err != nil {
		t.Fatalf("encode summary: %v", err)
	}

	out, err := RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	return out
}

func mustMerge(t *testing.T, inputs ...[]byte) schema.Result {
	t.Helper()

	res, err := Merge(inputs)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	if _, err := RenderJSON(res); err != nil {
		t.Fatalf("merged result does not validate against secruna.scan/v1: %v", err)
	}

	return res
}

func decodeMember[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()

	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode member: %v", err)
	}

	return v
}

// TestMergeFortyUserResults: forty --scope user results, half with
// run.host and half without, merge into one valid report with forty
// distinct user: units, one row per device in the per-unit table of the
// assessment and of the Markdown report, and the inventory, findings and
// coverage of every device (acceptance criterion 1).
func TestMergeFortyUserResults(t *testing.T) {
	t.Parallel()

	var inputs [][]byte

	var want []string

	for n := 1; n <= 40; n++ {
		fx := userFixture{}
		if n%2 == 0 {
			fx.host = fmt.Sprintf("dev-%02d.example.com", n)
		}

		inputs = append(inputs, userResult(t, fx))

		if fx.host != "" {
			want = append(want, "user:"+fx.host)
		} else {
			want = append(want, fmt.Sprintf("user:%d", n))
		}
	}

	slices.Sort(want)

	res := mustMerge(t, inputs...)

	units := decodeMember[[]unitJSON](t, res.Units)

	got := make([]string, 0, len(units))
	for _, u := range units {
		got = append(got, u.ID)
		if u.Kind != "user" {
			t.Errorf("unit %s: kind %q, want user", u.ID, u.Kind)
		}
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("units (-want +got):\n%s", diff)
	}

	run := decodeMember[runJSON](t, res.Run)
	if run.Units != 40 || run.Scope != "user" || run.Mode != "local" || run.FilesExamined != 120 || run.Host != "" {
		t.Errorf("run: units %d scope %s mode %s files %d host %q", run.Units, run.Scope, run.Mode, run.FilesExamined, run.Host)
	}

	if len(res.Findings) != 40 || len(res.Suppressed) != 40 || len(res.NotAssessed) != 40 || len(res.Diagnostics) != 40 {
		t.Errorf("findings %d, suppressed %d, not assessed %d, diagnostics %d; want 40 each",
			len(res.Findings), len(res.Suppressed), len(res.NotAssessed), len(res.Diagnostics))
	}

	inv := decodeMember[inventoryJSON](t, res.Inventory)
	if len(inv.Clients) != 40 || len(inv.ConfigRoots) != 1 {
		t.Errorf("inventory: %d clients, %d config roots; want 40 and 1", len(inv.Clients), len(inv.ConfigRoots))
	}

	cov := decodeMember[map[string]CoverageEntry](t, res.Coverage)
	if cov["ASI03"].Findings != 40 || cov["ASI03"].Status != "assessed" || cov["ASI04"].Status != "not_assessed" {
		t.Errorf("coverage ASI03 %+v, ASI04 %+v", cov["ASI03"], cov["ASI04"])
	}

	if len(res.Assessment) == 0 {
		t.Fatal("merged result has no assessment")
	}

	a := decodeMember[assessmentJSON](t, res.Assessment)
	if a.Organisation.Units != 40 || len(a.PerUnit) != 40 || a.Organisation.BySeverity.High != 40 {
		t.Errorf("assessment: %d units, %d per-unit rows, %d high", a.Organisation.Units, len(a.PerUnit), a.Organisation.BySeverity.High)
	}

	md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	_, table, ok := bytes.Cut(md, []byte("## Per-repository table"))
	if !ok {
		t.Fatal("Markdown has no per-unit table")
	}

	table, _, _ = bytes.Cut(table, []byte("\n## "))
	for _, id := range want {
		if !bytes.Contains(table, []byte("| "+id+" |")) {
			t.Errorf("per-unit table has no row for %s", id)
		}
	}
}

// TestMergeKeepsSecretsPerDevice: two devices whose secret findings share a
// fingerprint stay two findings in two units, each with the finding id of
// its own unit (acceptance criterion 2, US-2.9).
func TestMergeKeepsSecretsPerDevice(t *testing.T) {
	t.Parallel()

	res := mustMerge(t,
		userResult(t, userFixture{host: "alice-laptop"}),
		userResult(t, userFixture{host: "bob-laptop"}))

	type row struct{ Unit, ID, Fingerprint string }

	var got []row
	for _, f := range res.Findings {
		got = append(got, row{f.Unit, f.ID, f.Fingerprint})
	}

	want := []row{
		{"user:alice-laptop", mergeFindingID("user:alice-laptop", sharedFingerprint), sharedFingerprint},
		{"user:bob-laptop", mergeFindingID("user:bob-laptop", sharedFingerprint), sharedFingerprint},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	for _, s := range res.Suppressed {
		if s.Finding.Unit != s.Suppression.Unit || !strings.HasPrefix(s.Finding.Unit, "user:") {
			t.Errorf("suppressed finding in unit %q with suppression unit %q", s.Finding.Unit, s.Suppression.Unit)
		}
	}
}

// TestMergeRefusesOtherMajorVersion: a v1 and a fabricated v2 result, or
// two v2 results, are refused (acceptance criterion 3); so is anything
// whose schema member is absent or not a scan result.
func TestMergeRefusesOtherMajorVersion(t *testing.T) {
	t.Parallel()

	v1 := userResult(t, userFixture{host: "alice-laptop"})
	v2 := bytes.Replace(userResult(t, userFixture{host: "bob-laptop"}),
		[]byte(`"schema": "secruna.scan/v1"`), []byte(`"schema": "secruna.scan/v2"`), 1)

	if bytes.Equal(v2, userResult(t, userFixture{host: "bob-laptop"})) {
		t.Fatal("fixture: the schema member was not replaced")
	}

	cases := map[string][][]byte{
		"v1 and v2":      {v1, v2},
		"v2 and v1":      {v2, v1},
		"v2 only":        {v2, v2},
		"no schema":      {v1, []byte(`{"findings":[]}`)},
		"other document": {v1, []byte(`{"schema":"secruna.policy/v1"}`)},
	}
	for name, inputs := range cases {
		if _, err := Merge(inputs); !errors.Is(err, ErrMergeRefused) {
			t.Errorf("%s: err = %v, want ErrMergeRefused", name, err)
		}
	}
}

// TestMergeSummaryIsSumOfInputs: the merged summary of user results and the
// four-repository result equals the sum of the inputs' summaries, and the
// result validates against secruna.scan/v1 (acceptance criterion 4).
func TestMergeSummaryIsSumOfInputs(t *testing.T) {
	t.Parallel()

	repos, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	inputs := [][]byte{userResult(t, userFixture{host: "alice-laptop"}), repos, userResult(t, userFixture{})}

	var want summaryJSON

	want.BySeverity, want.ByConfidence = map[string]int{}, map[string]int{}
	for _, in := range inputs {
		var doc struct{ Summary summaryJSON }
		if err := json.Unmarshal(in, &doc); err != nil {
			t.Fatal(err)
		}

		s := doc.Summary
		want.Total += s.Total
		want.Suppressed += s.Suppressed
		want.Baselined += s.Baselined
		want.FailOnCount += s.FailOnCount
		want.Hidden += s.Hidden

		for k, v := range s.BySeverity {
			want.BySeverity[k] += v
		}

		for k, v := range s.ByConfidence {
			want.ByConfidence[k] += v
		}
	}

	res := mustMerge(t, inputs...)

	ignoreTopRules := cmp.FilterPath(func(p cmp.Path) bool { return p.Last().String() == ".TopRules" }, cmp.Ignore())

	got := decodeMember[summaryJSON](t, res.Summary)
	if diff := cmp.Diff(want, got, ignoreTopRules); diff != "" {
		t.Errorf("summary (-sum of inputs +merged):\n%s", diff)
	}

	if want.Total == 0 || want.Suppressed == 0 || want.Baselined == 0 || want.Hidden == 0 {
		t.Errorf("fixture: a summary count is zero: %+v", want)
	}

	// fail_on_count is checked a second way, independent of the inputs'
	// summaries: every fixture runs with --fail-on high and exempts no
	// finding, so the count is the merged findings at high or above.
	atOrAboveHigh := 0

	for _, f := range res.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			atOrAboveHigh++
		}
	}

	if got.FailOnCount != atOrAboveHigh || atOrAboveHigh != 6 {
		t.Errorf("fail_on_count = %d, merged findings at high or above = %d; want 6 each", got.FailOnCount, atOrAboveHigh)
	}

	baselined := decodeMember[struct{ Count int }](t, res.Baselined)
	if baselined.Count != want.Baselined {
		t.Errorf("baselined.count = %d, want %d", baselined.Count, want.Baselined)
	}

	run := decodeMember[runJSON](t, res.Run)
	if run.Scope != "all" || run.Units != 6 || run.ExitCode != 1 {
		t.Errorf("run: scope %s units %d exit code %d; want all, 6, 1", run.Scope, run.Units, run.ExitCode)
	}
}

// TestMergeRulesVersions: different rule versions are recorded in run.flags
// as merged_rules_versions, in sorted order; equal versions add no flag.
func TestMergeRulesVersions(t *testing.T) {
	t.Parallel()

	flags := func(inputs ...[]byte) []string {
		return decodeMember[runJSON](t, mustMerge(t, inputs...).Run).Flags
	}

	got := flags(userResult(t, userFixture{host: "a", rulesVersion: "2026.12"}), userResult(t, userFixture{host: "b"}))
	if !slices.Contains(got, "merged_rules_versions=2026.11,2026.12") {
		t.Errorf("flags %q lack merged_rules_versions=2026.11,2026.12", got)
	}

	got = flags(userResult(t, userFixture{host: "a"}), userResult(t, userFixture{host: "b"}))
	if slices.ContainsFunc(got, func(f string) bool { return strings.HasPrefix(f, "merged_rules_versions") }) {
		t.Errorf("flags %q record rule versions that do not differ", got)
	}
}

// TestMergeUnitNames: a unit labelled at collection time keeps its label,
// a host name of up to 253 characters (the DNS limit) names its unit, a
// host with other characters or a longer one falls back to the argument
// position, and a repository unit keeps its id.
func TestMergeUnitNames(t *testing.T) {
	t.Parallel()

	longHost := strings.Repeat("a", 60) + ".build.example.com"

	repos, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	res := mustMerge(t,
		userResult(t, userFixture{host: "ignored", unit: "user:alice"}),
		repos,
		userResult(t, userFixture{host: "bad host/name"}),
		userResult(t, userFixture{host: longHost}),
		userResult(t, userFixture{host: strings.Repeat("a", 254)}))

	var got []string
	for _, u := range decodeMember[[]unitJSON](t, res.Units) {
		got = append(got, u.ID)
	}

	want := []string{
		"github.com/acme/api", "github.com/acme/app", "github.com/acme/docs", "github.com/acme/web",
		"user:3", "user:5", "user:" + longHost, "user:alice",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("units (-want +got):\n%s", diff)
	}
}

// TestMergeRefusals: results that cannot be merged are refused, never
// merged into a partial report.
func TestMergeRefusals(t *testing.T) {
	t.Parallel()

	repos, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	a := userResult(t, userFixture{host: "alice-laptop"})
	cases := map[string][][]byte{
		"no input":          nil,
		"same unit twice":   {repos, repos},
		"same host twice":   {a, a},
		"different modes":   {a, userResult(t, userFixture{host: "b", mode: "staged"})},
		"not JSON":          {a, []byte("{")},
		"schema violation":  {a, []byte(`{"schema":"secruna.scan/v1"}`)},
		"absent baselined":  {a, withoutMember(t, userResult(t, userFixture{host: "b"}), "baselined")},
		"upload projection": {a, withRunMember(t, userResult(t, userFixture{host: "b"}), "projection", "upload")},
	}
	for name, inputs := range cases {
		if _, err := Merge(inputs); !errors.Is(err, ErrMergeRefused) {
			t.Errorf("%s: err = %v, want ErrMergeRefused", name, err)
		}
	}

	// Every top-level member is required by secruna.scan/v1, so an absent
	// one is refused by the schema check before any member is decoded.
	_, err = Merge(cases["absent baselined"])
	if err == nil || !strings.Contains(err.Error(), "does not validate") {
		t.Errorf("absent baselined: err = %v, want a schema refusal", err)
	}
}

// withoutMember returns the result data without its top-level member key.
func withoutMember(t *testing.T, data []byte, key string) []byte {
	t.Helper()

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	delete(doc, key)

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// withRunMember returns the result data with run.<key> set to value.
func withRunMember(t *testing.T, data []byte, key string, value any) []byte {
	t.Helper()

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	run := decodeMember[map[string]any](t, doc["run"])
	run[key] = value

	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}

	doc["run"] = b

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// withNotAssessed returns the result data with its not_assessed member set
// to entries.
func withNotAssessed(t *testing.T, data []byte, entries ...schema.NotAssessed) []byte {
	t.Helper()

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(append([]schema.NotAssessed{}, entries...))
	if err != nil {
		t.Fatal(err)
	}

	doc["not_assessed"] = raw

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// TestMergeScopesRunWideNotAssessed: an entry without a unit speaks for the
// whole run of its input, not for the other inputs of the merge. It is
// attributed to the units of its input, so a rule that one device did not
// assess is partially assessed in the merged report, and not assessed only
// when every device lacks it.
func TestMergeScopesRunWideNotAssessed(t *testing.T) {
	t.Parallel()

	runWide := schema.NotAssessed{RuleID: "SCN-801", Reason: "rule_skipped"}
	file := schema.NotAssessed{Path: "/home/alice/.codex/config.toml", Reason: "input_unparsed"}

	alice := userResult(t, userFixture{host: "alice-laptop"})
	bob := userResult(t, userFixture{host: "bob-laptop"})

	repos, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	in := func(na schema.NotAssessed, unit string) schema.NotAssessed {
		na.Unit = unit
		return na
	}

	cases := []struct {
		name   string
		inputs [][]byte
		want   []schema.NotAssessed
		status string // of ASI04, the category of SCN-801
	}{
		{
			"one of two devices",
			[][]byte{withNotAssessed(t, alice, runWide, file), withNotAssessed(t, bob)},
			[]schema.NotAssessed{in(file, "user:alice-laptop"), in(runWide, "user:alice-laptop")},
			"partially_assessed",
		},
		{
			"every device",
			[][]byte{withNotAssessed(t, alice, runWide), withNotAssessed(t, bob, runWide)},
			[]schema.NotAssessed{in(runWide, "user:alice-laptop"), in(runWide, "user:bob-laptop")},
			"not_assessed",
		},
		{
			// A file without a unit cannot be attributed to one of several.
			"several units in one result",
			[][]byte{withNotAssessed(t, repos, runWide, file), withNotAssessed(t, bob)},
			[]schema.NotAssessed{
				file, in(runWide, "github.com/acme/api"), in(runWide, "github.com/acme/app"),
				in(runWide, "github.com/acme/docs"), in(runWide, "github.com/acme/web"),
			},
			"partially_assessed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := mustMerge(t, tc.inputs...)
			if diff := cmp.Diff(tc.want, res.NotAssessed); diff != "" {
				t.Errorf("not assessed (-want +got):\n%s", diff)
			}

			cov := decodeMember[map[string]CoverageEntry](t, res.Coverage)["ASI04"]
			if cov.Status != tc.status || !slices.Contains(cov.RulesNotAssessed, "SCN-801") {
				t.Errorf("ASI04 is %s with rules not assessed %v, want %s with SCN-801", cov.Status, cov.RulesNotAssessed, tc.status)
			}
		})
	}
}

// TestMergeRuleAbsentFromOtherResult: a result whose rule set lacks a rule
// is no evidence that the rule was assessed. When every unit that has the
// rule did not assess it, its category is not assessed in the merged report,
// whether the entry names the rule, its category or neither, with or without
// a unit; when one unit did assess it, the category is partially assessed.
func TestMergeRuleAbsentFromOtherResult(t *testing.T) {
	t.Parallel()

	alice := userResult(t, userFixture{host: "alice-laptop"})
	carol := withNotAssessed(t, userResult(t, userFixture{host: "carol-laptop"}))

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(withNotAssessed(t, userResult(t, userFixture{host: "bob-laptop"})), &doc); err != nil {
		t.Fatal(err)
	}

	cov := decodeMember[map[string]CoverageEntry](t, doc["coverage"])
	e := cov["ASI04"]
	e.Rules, e.RulesNotAssessed = []string{}, []string{}
	cov["ASI04"] = e

	var err error
	if doc["coverage"], err = json.Marshal(cov); err != nil {
		t.Fatal(err)
	}

	bob, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	for name, na := range map[string]schema.NotAssessed{
		"rule":          {RuleID: "SCN-801", Reason: "rule_skipped"},
		"rule and unit": {RuleID: "SCN-801", Unit: "user", Reason: "rule_skipped"},
		"category":      {ASI: "ASI04", Reason: "rule_skipped"},
		"whole run":     {Reason: "rule_skipped"},
	} {
		status := func(inputs ...[]byte) string {
			return decodeMember[map[string]CoverageEntry](t, mustMerge(t, inputs...).Coverage)["ASI04"].Status
		}

		skipped := withNotAssessed(t, alice, na)
		if got := status(skipped, bob); got != "not_assessed" {
			t.Errorf("%s: ASI04 is %s although no unit assessed its rule, want not_assessed", name, got)
		}

		if got := status(skipped, bob, carol); got != "partially_assessed" {
			t.Errorf("%s: ASI04 is %s although one unit assessed its rule, want partially_assessed", name, got)
		}
	}
}

// TestScopeNotAssessedLimit: attributing a run-wide entry to units never
// adds more entries than the limit; an entry past it stays run-wide, which
// reports less coverage, never more. A result without units keeps it too.
func TestScopeNotAssessedLimit(t *testing.T) {
	t.Parallel()

	na := schema.NotAssessed{RuleID: "SCN-801", Reason: "rule_skipped"}
	units := []unitJSON{{ID: "a"}, {ID: "user"}}
	names := map[string]string{"user": "user:1"}

	of := func(unit string) schema.NotAssessed {
		n := na
		n.Unit = unit

		return n
	}

	cases := []struct {
		name  string
		units []unitJSON
		room  int // entries that may be added
		want  []schema.NotAssessed
	}{
		{"at the limit", units, 1, []schema.NotAssessed{of("a"), of("user:1")}},
		{"past the limit", units, 0, []schema.NotAssessed{na}},
		{"one unit adds none", units[1:], 0, []schema.NotAssessed{of("user:1")}},
		{"no units", nil, 1, []schema.NotAssessed{na}},
	}
	for _, tc := range cases {
		if diff := cmp.Diff(tc.want, scopeNotAssessed(na, tc.units, names, tc.room)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestMergeToolVersions: different binary versions are recorded in run.flags
// as merged_tool_versions, in sorted order; equal versions add no flag.
func TestMergeToolVersions(t *testing.T) {
	t.Parallel()

	a, b := userResult(t, userFixture{host: "a"}), userResult(t, userFixture{host: "b"})
	newer := bytes.Replace(a, []byte(`"version": "0.1.0"`), []byte(`"version": "0.2.0"`), 1)

	if bytes.Equal(a, newer) {
		t.Fatal("fixture: the tool version was not replaced")
	}

	got := decodeMember[runJSON](t, mustMerge(t, newer, b).Run).Flags
	if !slices.Contains(got, "merged_tool_versions=0.1.0,0.2.0") {
		t.Errorf("flags %q lack merged_tool_versions=0.1.0,0.2.0", got)
	}

	got = decodeMember[runJSON](t, mustMerge(t, a, b).Run).Flags
	if slices.ContainsFunc(got, func(f string) bool { return strings.HasPrefix(f, "merged_tool_versions") }) {
		t.Errorf("flags %q record tool versions that do not differ", got)
	}
}

// FuzzMerge: no pair of inputs makes Merge panic, and whatever it accepts
// validates against secruna.scan/v1.
func FuzzMerge(f *testing.F) {
	a := userResult(f, userFixture{host: "alice-laptop"})
	f.Add(a, userResult(f, userFixture{}))
	f.Add(a, []byte(`{"schema":"secruna.scan/v2"}`))

	f.Fuzz(func(t *testing.T, x, y []byte) {
		res, err := Merge([][]byte{x, y})
		if err != nil {
			return
		}

		if _, err := RenderJSON(res); err != nil {
			t.Fatalf("accepted inputs give an invalid result: %v", err)
		}
	})
}

// TestMergeFillsClientVersionSource: version_source is optional in an
// input, but the merged report must still validate; a client record without
// it is merged as not_detected, or detect_versions when it has a version
// (fuzz input of FuzzMerge).
func TestMergeFillsClientVersionSource(t *testing.T) {
	for name, tc := range map[string]struct {
		version string
		want    string
	}{
		"no version": {want: "not_detected"},
		"a version":  {version: "1.2.3", want: "detect_versions"},
	} {
		t.Run(name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(userResult(t, userFixture{host: "alice-laptop"}), &doc); err != nil {
				t.Fatal(err)
			}

			inv, _ := doc["inventory"].(map[string]any)
			clients, _ := inv["clients"].([]any)
			client, _ := clients[0].(map[string]any)
			delete(client, "version_source")
			delete(client, "also_read_by")

			if tc.version != "" {
				client["version"] = tc.version
			}

			in, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}

			res, err := Merge([][]byte{in, userResult(t, userFixture{})})
			if err != nil {
				t.Fatalf("Merge: %v", err)
			}

			out, err := RenderJSON(res)
			if err != nil {
				t.Fatalf("the merged result does not validate: %v", err)
			}

			var got struct {
				Inventory struct {
					Clients []struct {
						Unit          string `json:"unit"`
						VersionSource string `json:"version_source"`
					} `json:"clients"`
				} `json:"inventory"`
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}

			for _, c := range got.Inventory.Clients {
				if c.Unit == "user:alice-laptop" && c.VersionSource != tc.want {
					t.Errorf("version_source = %q, want %q", c.VersionSource, tc.want)
				}
			}
		})
	}
}

// edited returns the result data after edit changed its decoded document.
func edited(t *testing.T, data []byte, edit func(doc map[string]any)) []byte {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	edit(doc)

	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// TestMergeMarkdownGolden: the Markdown report of two devices, one without
// run.host, and the four-repository result matches its golden file.
func TestMergeMarkdownGolden(t *testing.T) {
	t.Parallel()

	repos, err := os.ReadFile(fourReposResult)
	if err != nil {
		t.Fatal(err)
	}

	res := mustMerge(t, userResult(t, userFixture{host: "alice-laptop"}), repos, userResult(t, userFixture{}))

	md, err := RenderMarkdownWithAssessment(res, MarkdownOptions{GeneratedAt: generatedAt()})
	if err != nil {
		t.Fatalf("RenderMarkdownWithAssessment: %v", err)
	}

	checkGolden(t, "testdata/merge/merged.golden.md", string(md))
	checkTables(t, string(md))
}

// TestMergePublishTooling: the publish commands of every input are united,
// each in its renamed unit and ordered by unit, also when a merged result is
// merged again; without one in any input the member stays absent.
func TestMergePublishTooling(t *testing.T) {
	t.Parallel()

	with := func(host, program string) []byte {
		return edited(t, userResult(t, userFixture{host: host}), func(doc map[string]any) {
			inv, _ := doc["inventory"].(map[string]any)
			inv["publish_tooling"] = []any{map[string]any{"unit": "user", "program": program, "subcommand": "publish", "sources": []any{"scripts/release.sh"}}}
		})
	}
	tool := func(unit, program string) PublishTool {
		return PublishTool{Unit: unit, Program: program, Subcommand: "publish", Sources: []string{"scripts/release.sh"}}
	}
	published := func(res schema.Result) []PublishTool {
		return decodeMember[struct {
			Publish []PublishTool `json:"publish_tooling"`
		}](t, res.Inventory).Publish
	}

	first := mustMerge(t, with("bob-laptop", "npm"), with("alice-laptop", "npm"))

	want := []PublishTool{tool("user:alice-laptop", "npm"), tool("user:bob-laptop", "npm")}
	if diff := cmp.Diff(want, published(first)); diff != "" {
		t.Errorf("publish tooling (-want +got):\n%s", diff)
	}

	again, err := RenderJSON(first)
	if err != nil {
		t.Fatal(err)
	}

	want = append(want, tool("user:carol-laptop", "cargo"))
	if diff := cmp.Diff(want, published(mustMerge(t, with("carol-laptop", "cargo"), again))); diff != "" {
		t.Errorf("publish tooling of a second merge (-want +got):\n%s", diff)
	}

	if res := mustMerge(t, userResult(t, userFixture{})); bytes.Contains(res.Inventory, []byte("publish_tooling")) {
		t.Errorf("inventory without a publish command has the member: %s", res.Inventory)
	}
}

// TestMergeBaselined: the fixed entries of the inputs are added and their
// fingerprints concatenated, one per baselined finding; the baseline file is
// named only when every input used it.
func TestMergeBaselined(t *testing.T) {
	t.Parallel()

	fp := func(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }
	with := func(host, baseline string, fixed int, fingerprint string) []byte {
		return edited(t, userResult(t, userFixture{host: host}), func(doc map[string]any) {
			b, _ := doc["baselined"].(map[string]any)
			b["baseline"], b["fixed"], b["fingerprints"] = baseline, fixed, []any{fingerprint}
		})
	}
	plain := userResult(t, userFixture{host: "carol-laptop"})
	alice := with("alice-laptop", "baseline.json", 2, fp("2"))

	for _, tc := range []struct {
		name   string
		inputs [][]byte
		want   string
	}{
		{
			"common baseline",
			[][]byte{alice, with("bob-laptop", "baseline.json", 3, fp("1"))},
			`"baseline":"baseline.json","count":2,"fixed":5,"fingerprints":["` + fp("1") + `","` + fp("2") + `"]`,
		},
		{
			"same fingerprint on two devices",
			[][]byte{alice, with("bob-laptop", "other.json", 0, fp("2"))},
			`"count":2,"fixed":2,"fingerprints":["` + fp("2") + `","` + fp("2") + `"]`,
		},
		{
			"one input without them",
			[][]byte{alice, plain},
			`"count":2,"fixed":2,"fingerprints":["` + fp("2") + `"]`,
		},
		{"no input has them", [][]byte{plain}, `"count":1`},
	} {
		got := decodeMember[map[string]any](t, mustMerge(t, tc.inputs...).Baselined)
		delete(got, "by_severity")

		if diff := cmp.Diff(decodeMember[map[string]any](t, json.RawMessage("{"+tc.want+"}")), got); diff != "" {
			t.Errorf("%s: baselined (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestMergeNamesDroppedMembers: a comparison with a previous result and a
// lock check speak for one run and are not merged. run.flags names each one
// that an input has, so a failed lock check does not disappear unseen.
func TestMergeNamesDroppedMembers(t *testing.T) {
	t.Parallel()

	const flag = "merged_dropped_members="

	with := func(host string, members map[string]any) []byte {
		return edited(t, userResult(t, userFixture{host: host}), func(doc map[string]any) { maps.Copy(doc, members) })
	}
	comparison := map[string]any{"previous": "before.json", "new": []any{}, "fixed": []any{}, "unchanged": 1, "changed": []any{}}
	lock := map[string]any{"path": ".secruna/lock.json", "status": "failed"}
	plain := userResult(t, userFixture{host: "carol-laptop"})

	for _, tc := range []struct {
		name   string
		inputs [][]byte
		want   []string
	}{
		{"none", [][]byte{plain}, nil},
		{"lock", [][]byte{plain, with("a", map[string]any{"lock": lock})}, []string{flag + "lock"}},
		{
			"both, in two results",
			[][]byte{with("a", map[string]any{"lock": lock}), plain, with("b", map[string]any{"comparison": comparison, "lock": lock})},
			[]string{flag + "comparison,lock"},
		},
	} {
		res := mustMerge(t, tc.inputs...)
		if len(res.Comparison) != 0 || len(res.Lock) != 0 {
			t.Errorf("%s: the merged result has a comparison or lock member", tc.name)
		}

		var got []string

		for _, f := range decodeMember[runJSON](t, res.Run).Flags {
			if strings.HasPrefix(f, flag) {
				got = append(got, f)
			}
		}

		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("%s: flags (-want +got):\n%s", tc.name, diff)
		}
	}
}
