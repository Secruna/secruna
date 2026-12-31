// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const (
	examplesDir   = "../../../docs/examples/scan"
	exampleResult = examplesDir + "/scan-result.json"
	exampleSARIF  = examplesDir + "/scan-result.sarif"
	// The OASIS SARIF 2.1.0 schema (errata01), copied into testdata; see
	// testdata/README.md.
	oasisSchema = "testdata/sarif-schema-2.1.0.json"
)

// exampleRules is the rule metadata of the nine rules of the example, as the
// generator docs/examples/scan/gen_examples.py (RULE_META and the
// default severities) uses it.
func exampleRules() map[string]Rule {
	r := func(id, name, checks, sev, conf, target string, asi ...string) Rule {
		return Rule{ID: id, Name: name, Checks: checks, Severity: sev, Confidence: conf, Target: target, ASI: asi}
	}

	list := []Rule{
		r("SCN-101", "RepositoryClaudeCodeHooks", "A hook in a repository settings file runs a command on every developer's machine.", "high", "high", "claude-code", "ASI05"),
		r("SCN-501", "HardCodedSecretInMcpConfig", "A literal credential in an MCP server configuration.", "high", "high", "mcp", "ASI03"),
		r("SCN-502", "UnpinnedMcpServer", "An MCP server launched through a package runner without an exact version.", "high", "high", "mcp", "ASI04"),
		r("SCN-506", "AllMcpToolsPreApproved", "Every tool of an MCP server runs without approval.", "medium", "high", "mcp", "ASI02"),
		r("SCN-509", "WritableSourceControlMcpServer", "The GitHub MCP server runs with write tools.", "medium", "medium", "mcp", "ASI02"),
		r("SCN-601", "AgentOnUntrustedTriggerWithCredentials", "An agent runs on an untrusted trigger with secrets or a write token.", "critical", "high", "gha", "ASI01", "ASI03"),
		r("SCN-602", "UntrustedCheckoutBeforeAgent", "Pull-request code is checked out at the workspace root before the agent runs.", "critical", "high", "gha", "ASI01", "ASI05"),
		r("SCN-606", "AgentActionNotPinned", "An agent action is not pinned to a commit SHA.", "medium", "high", "gha", "ASI04"),
		r("SCN-704", "AgentConfigWithoutCodeOwners", "Agent configuration is not covered by CODEOWNERS.", "low", "high", "repo", "ASI04"),
	}

	m := make(map[string]Rule, len(list))
	for _, x := range list {
		m[x.ID] = x
	}

	return m
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return b
}

func loadResult(t *testing.T) *schema.Result {
	t.Helper()

	var res schema.Result
	if err := json.Unmarshal(readFile(t, exampleResult), &res); err != nil {
		t.Fatalf("decode example result: %v", err)
	}

	return &res
}

func renderExample(t *testing.T) []byte {
	t.Helper()

	out, err := Render(loadResult(t), Options{Rules: exampleRules()})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	return out
}

func decodeAny(t *testing.T, b []byte) map[string]any {
	t.Helper()

	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return v
}

func decodeLog(t *testing.T, b []byte) Log {
	t.Helper()

	var l Log
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}

	return l
}

// offlineLoader refuses every URL: only the copied schema and the built-in
// metaschemas resolve.
type offlineLoader struct{}

func (offlineLoader) Load(string) (any, error) { return nil, errors.New("no loading") }

func validateOASIS(t *testing.T, doc []byte) error {
	t.Helper()

	src, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFile(t, oasisSchema)))
	if err != nil {
		t.Fatalf("schema JSON: %v", err)
	}

	const url = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

	c := jsonschema.NewCompiler()
	c.UseLoader(offlineLoader{})
	c.AssertFormat()

	if err := c.AddResource(url, src); err != nil {
		t.Fatalf("add schema: %v", err)
	}

	sch, err := c.Compile(url)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("instance: %w", err)
	}

	return sch.Validate(inst)
}

// Criterion 1: the SARIF of the sample validates against the OASIS schema; a
// broken document does not (negative control of the validator).
func TestExampleValidatesAgainstOASISSchema(t *testing.T) {
	t.Parallel()

	out := renderExample(t)
	if err := validateOASIS(t, out); err != nil {
		t.Fatalf("rendered SARIF does not validate: %v", err)
	}

	if err := validateOASIS(t, readFile(t, exampleSARIF)); err != nil {
		t.Fatalf("example SARIF does not validate: %v", err)
	}

	broken := bytes.Replace(out, []byte(`"level": "error"`), []byte(`"level": "fatal"`), 1)
	if bytes.Equal(broken, out) {
		t.Fatal("negative control: no level to break")
	}

	if err := validateOASIS(t, broken); err == nil {
		t.Fatal("negative control: a level outside the enum validated")
	}
}

// normaliseVersions replaces the tool version, which follows the build.
func normaliseVersions(doc map[string]any) {
	for _, run := range doc["runs"].([]any) {
		d := run.(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
		d["version"], d["semanticVersion"] = "X", "X"
	}
}

// checkSpecExtras asserts, value by value, the two members that
// scan-engine §6.1 requires but the example generator does not write, and
// then removes them from the rendered document so that the rest compares with
// the example strictly:
//   - properties.evidence must equal the finding's evidence without its secret
//     summaries (a top-level secret_summary member or an object with prefix4
//     or sha256_8);
//   - the first k relatedLocations must be the finding's k related_locations,
//     in order, with ids 1…k, the message "Related location: <label>"
//     ("Related location" without a label), the unit-relative path and the
//     start line; the
//     entries after them (from related[]) are renumbered from 1.
func checkSpecExtras(t *testing.T, got map[string]any, res *schema.Result) {
	t.Helper()

	byID := map[string]schema.Finding{}
	for _, f := range allFindings(res) {
		byID[f.ID] = f
	}

	for _, run := range got["runs"].([]any) {
		for _, r := range run.(map[string]any)["results"].([]any) {
			rm := r.(map[string]any)
			props := rm["properties"].(map[string]any)
			f := byID[props["finding_id"].(string)]

			if want := wantEvidence(t, f.Evidence); !reflect.DeepEqual(props["evidence"], want) {
				t.Errorf("%s: properties.evidence = %v, want %v", f.ID, props["evidence"], want)
			}

			delete(props, "evidence")

			k := len(f.RelatedLocations)
			if k == 0 {
				continue
			}

			rel, _ := rm["relatedLocations"].([]any)
			if len(rel) < k {
				t.Fatalf("%s: %d relatedLocations, want at least %d", f.ID, len(rel), k)
			}

			for i, rl := range f.RelatedLocations {
				text := "Related location"
				if rl.Label != "" {
					text += ": " + rl.Label
				}

				want := map[string]any{
					"id":      float64(i + 1),
					"message": map[string]any{"text": text},
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": rl.Path, "uriBaseId": "%SRCROOT%"},
						"region":           map[string]any{"startLine": float64(rl.StartLine)},
					},
				}

				if !reflect.DeepEqual(rel[i], want) {
					t.Errorf("%s: relatedLocations[%d] = %v, want %v", f.ID, i, rel[i], want)
				}
			}

			rel = rel[k:]
			if len(rel) == 0 {
				delete(rm, "relatedLocations")

				continue
			}

			for i, x := range rel {
				x.(map[string]any)["id"] = float64(i + 1)
			}

			rm["relatedLocations"] = rel
		}
	}
}

// wantEvidence is the evidence of the example without its secret summaries,
// written independently of withoutSecretSummaries (the example has them at the
// top level only).
func wantEvidence(t *testing.T, raw json.RawMessage) any {
	t.Helper()

	var ev map[string]any
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatalf("example evidence: %v", err)
	}

	delete(ev, "secret_summary")

	for k, v := range ev {
		if m, ok := v.(map[string]any); ok {
			_, p := m["prefix4"]
			_, s := m["sha256_8"]

			if p || s {
				delete(ev, k)
			}
		}
	}

	return ev
}

func allFindings(res *schema.Result) []schema.Finding {
	out := slices.Clone(res.Findings)
	for _, s := range res.Suppressed {
		out = append(out, s.Finding)
	}

	return out
}

// shape replaces every scalar by its JSON type, so that two documents compare
// in structure only.
func shape(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = shape(e)
		}

		return m
	case []any:
		s := make([]any, len(x))
		for i, e := range x {
			s[i] = shape(e)
		}

		return s
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// Criterion 2: the rendered example equals the example file in structure
// (after normalising versions) and in value. The two members that §6.1
// requires and the example omits are asserted exactly by checkSpecExtras
// before they are removed; nothing is removed from the example.
func TestExampleGolden(t *testing.T) {
	t.Parallel()

	res := loadResult(t)
	got := decodeAny(t, renderExample(t))
	want := decodeAny(t, readFile(t, exampleSARIF))

	normaliseVersions(got)
	normaliseVersions(want)
	checkSpecExtras(t, got, res)

	if gs, ws := shape(got), shape(want); !reflect.DeepEqual(gs, ws) {
		gb, _ := json.MarshalIndent(gs, "", " ")
		wb, _ := json.MarshalIndent(ws, "", " ")
		t.Fatalf("structure differs\n got: %s\nwant: %s", gb, wb)
	}

	if !reflect.DeepEqual(got, want) {
		gb, _ := json.MarshalIndent(got, "", " ")
		wb, _ := json.MarshalIndent(want, "", " ")
		t.Fatalf("values differ\n got: %s\nwant: %s", gb, wb)
	}
}

// TestFieldMapping checks the mapping table field by field on the example.
func TestFieldMapping(t *testing.T) {
	t.Parallel()

	res := loadResult(t)
	l := decodeLog(t, renderExample(t))

	if l.Schema != "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json" || l.Version != "2.1.0" {
		t.Fatalf("$schema, version = %q, %q", l.Schema, l.Version)
	}

	if len(l.Runs) != 1 {
		t.Fatalf("runs = %d, want 1 (one unit)", len(l.Runs))
	}

	run := l.Runs[0]
	d := run.Tool.Driver

	if d.Name != "Secruna Scan" || d.Version != "0.1.0" || d.SemanticVersion != "0.1.0" || d.InformationURI != "https://secruna.com/docs/scan" {
		t.Fatalf("driver = %+v", d)
	}

	if run.AutomationDetails.ID != "secruna-scan/github.com/acme/app/" {
		t.Fatalf("automationDetails.id = %q", run.AutomationDetails.ID)
	}

	ids := make([]string, len(d.Rules))
	for i, r := range d.Rules {
		ids[i] = r.ID
	}

	if !slices.IsSorted(ids) || len(ids) != 9 {
		t.Fatalf("rules = %v, want 9 sorted ids", ids)
	}

	r101 := d.Rules[0]
	if r101.Name != "RepositoryClaudeCodeHooks" || r101.HelpURI != "https://secruna.com/docs/rules/scn-101" ||
		r101.Properties["security-severity"] != "8.0" || r101.ShortDescription.Text != "Repository-committed Claude Code hooks" ||
		r101.Help.Markdown != "**Fix.** "+r101.Help.Text+"\n\nRun `secruna rules show SCN-101` for the rationale and false-positive notes." {
		t.Fatalf("SCN-101 descriptor = %+v", r101)
	}

	for _, r := range run.Results {
		if d.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("%s: ruleIndex %d names %s", r.RuleID, r.RuleIndex, d.Rules[r.RuleIndex].ID)
		}
	}

	f := res.Findings[0]
	r := run.Results[0]

	if r.Message.Text != f.Title+". "+f.Message {
		t.Errorf("message.text = %q", r.Message.Text)
	}

	if r.Properties.FindingID != f.ID || r.Properties.SecrunaSeverity != "critical" || r.Properties.SecuritySeverity != "9.5" ||
		r.Properties.Unit != "github.com/acme/app" || r.Properties.Scope != "project" || r.Properties.Confidence != "high" {
		t.Errorf("properties = %+v", r.Properties)
	}

	sec := run.Properties["secruna"]
	if sec.Schema != "secruna.scan/v1" || sec.RulesVersion != "2026.11" || sec.FeedVersion == nil || *sec.FeedVersion != 3 {
		t.Errorf("properties.secruna = %+v", sec)
	}

	if sec.Coverage["ASI07"].Status != "not_assessed" || !slices.Contains(sec.NotAssessed, "ASI07") {
		t.Errorf("not assessed ASI07 missing: %+v", sec)
	}

	inv := run.Invocations[0]
	if !inv.ExecutionSuccessful || inv.ExitCode != 1 || len(inv.Notifications) != 3 || inv.Notifications[2].Level != "note" {
		t.Errorf("invocation = %+v", inv)
	}
}

// Criterion 3: exactly one unit-relative location whose startLine is the
// finding's; no absolute URI anywhere in the file.
func TestOneUnitRelativeLocation(t *testing.T) {
	t.Parallel()

	res := loadResult(t)
	out := renderExample(t)
	l := decodeLog(t, out)
	byID := map[string]schema.Finding{}

	for _, f := range allFindings(res) {
		byID[f.ID] = f
	}

	for _, r := range l.Runs[0].Results {
		f := byID[r.Properties.FindingID]
		if len(r.Locations) != 1 {
			t.Fatalf("%s: %d locations, want 1", f.ID, len(r.Locations))
		}

		pl := r.Locations[0].PhysicalLocation
		if pl.ArtifactLocation.URI != f.Location.Path || pl.ArtifactLocation.URIBaseID != "%SRCROOT%" {
			t.Errorf("%s: artifactLocation = %+v, want %q under %%SRCROOT%%", f.ID, pl.ArtifactLocation, f.Location.Path)
		}

		if pl.Region == nil || pl.Region.StartLine != f.Location.StartLine {
			t.Errorf("%s: region = %+v, want startLine %d", f.ID, pl.Region, f.Location.StartLine)
		}
	}

	walkURIs(t, decodeAny(t, out))
}

// walkURIs fails on any "uri" member that is absolute.
func walkURIs(t *testing.T, v any) {
	t.Helper()

	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if s, ok := e.(string); ok && k == "uri" && (strings.Contains(s, ":") || strings.HasPrefix(s, "/")) {
				t.Errorf("absolute uri %q", s)
			}

			walkURIs(t, e)
		}
	case []any:
		for _, e := range x {
			walkURIs(t, e)
		}
	}
}

func oneFinding() schema.Finding {
	tracked := true

	return schema.Finding{
		ID: "f_000000000001", RuleID: "SCN-101", RuleVersion: 1, Severity: "high", Confidence: "high",
		Title: "Repository-committed Claude Code hooks", Message: "A hook runs.", Target: "claude-code",
		ASI: []string{"ASI05"}, Unit: "github.com/acme/app", Scope: "project", GitTracked: &tracked,
		Location:    schema.Location{Path: ".claude/settings.json", StartLine: 3, EndLine: 3},
		Evidence:    json.RawMessage(`{}`),
		Remediation: "Remove the hook.", References: []string{},
		Fingerprint: "sha256:" + strings.Repeat("ab", 32),
	}
}

func oneResult(fs ...schema.Finding) *schema.Result {
	return &schema.Result{
		Schema:      "secruna.scan/v1",
		Tool:        json.RawMessage(`{"name":"secruna","version":"0.1.0","rules_version":"2026.11"}`),
		Run:         json.RawMessage(`{"complete":true,"exit_code":1}`),
		Units:       json.RawMessage(`[{"id":"github.com/acme/app"}]`),
		Findings:    fs,
		Suppressed:  []schema.Suppressed{},
		NotAssessed: []schema.NotAssessed{},
		Diagnostics: []schema.Diagnostic{},
		Coverage:    json.RawMessage(`{}`),
	}
}

// TestAbsolutePathRefused: a finding whose path is not unit-relative is
// ErrPath, never an absolute URI in the file. The same finding with a
// unit-relative path renders, so the path alone causes the refusal.
func TestAbsolutePathRefused(t *testing.T) {
	t.Parallel()

	if _, err := Render(oneResult(oneFinding()), Options{}); err != nil {
		t.Fatalf("unit-relative path: %v", err)
	}

	for _, p := range []string{"/home/alice/.claude/settings.json", "file:///x", `C:\x\settings.json`, "", "../outside.json"} {
		f := oneFinding()
		f.Location.Path = p

		if out, err := Render(oneResult(f), Options{}); !errors.Is(err, ErrPath) || out != nil {
			t.Errorf("path %q: err = %v with %d bytes, want ErrPath and no output", p, err, len(out))
		}
	}
}

// Criterion 4: a suppressed finding is present with an external suppression
// and its justification.
func TestSuppressedFinding(t *testing.T) {
	t.Parallel()

	res := loadResult(t)
	l := decodeLog(t, renderExample(t))
	s := res.Suppressed[0]

	var found bool

	for _, r := range l.Runs[0].Results {
		if r.Properties.FindingID != s.Finding.ID {
			if len(r.Suppressions) != 0 {
				t.Errorf("%s: unexpected suppressions", r.Properties.FindingID)
			}

			continue
		}

		found = true

		want := []Suppression{{Kind: "external", Status: "accepted", Justification: s.Suppression.Reason}}
		if !reflect.DeepEqual(r.Suppressions, want) {
			t.Errorf("suppressions = %+v, want %+v", r.Suppressions, want)
		}
	}

	if !found {
		t.Fatalf("suppressed finding %s missing", s.Finding.ID)
	}
}

// compactJSON removes the indentation of a raw member.
func compactJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()

	var b bytes.Buffer
	if len(raw) > 0 {
		if err := json.Compact(&b, raw); err != nil {
			t.Fatalf("compact: %v", err)
		}
	}

	return b.String()
}

// Criterion 5: properties.evidence holds no secret summary, at any depth.
func TestEvidenceHasNoSecretSummary(t *testing.T) {
	t.Parallel()

	l := decodeLog(t, renderExample(t))

	var saw501 bool

	for _, r := range l.Runs[0].Results {
		ev := compactJSON(t, r.Properties.Evidence)
		for _, bad := range []string{"secret_summary", "sha256_8", "prefix4", "lin_"} {
			if strings.Contains(ev, bad) {
				t.Errorf("%s: evidence contains %q: %s", r.RuleID, bad, ev)
			}
		}

		if r.RuleID == "SCN-501" {
			saw501 = true

			if !strings.Contains(ev, `"server":"linear"`) {
				t.Errorf("SCN-501: non-secret evidence dropped: %s", ev)
			}
		}
	}

	if !saw501 {
		t.Fatal("SCN-501 result missing")
	}

	f := oneFinding()
	f.Evidence = json.RawMessage(`{"a":{"secret_summary":{"pattern":"p"},"b":[{"pattern":"p","prefix4":"abcd","length":9,"sha256_8":"01234567"}]},"keep":"yes"}`)

	out, err := Render(oneResult(f), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	ev := compactJSON(t, decodeLog(t, out).Runs[0].Results[0].Properties.Evidence)
	if strings.Contains(ev, "secret_summary") || strings.Contains(ev, "abcd") || !strings.Contains(ev, `"keep":"yes"`) {
		t.Errorf("evidence = %s", ev)
	}
}

// TestLevelMapping: critical and high are error, medium warning, low and info
// note; security-severity per scan-engine §6.1; info has none; an unknown
// severity is refused.
func TestLevelMapping(t *testing.T) {
	t.Parallel()

	cases := []struct{ sev, level, secsev, problem string }{
		{"critical", "error", "9.5", "error"},
		{"high", "error", "8.0", "error"},
		{"medium", "warning", "5.5", "warning"},
		{"low", "note", "3.0", "recommendation"},
		{"info", "note", "", "recommendation"},
	}

	for _, c := range cases {
		f := oneFinding()
		f.Severity = c.sev

		out, err := Render(oneResult(f), Options{})
		if err != nil {
			t.Fatalf("%s: %v", c.sev, err)
		}

		run := decodeLog(t, out).Runs[0]
		r, d := run.Results[0], run.Tool.Driver.Rules[0]

		if r.Level != c.level || r.Properties.SecuritySeverity != c.secsev || r.Properties.SecrunaSeverity != c.sev {
			t.Errorf("%s: level %q security-severity %q", c.sev, r.Level, r.Properties.SecuritySeverity)
		}

		if d.DefaultConfiguration.Level != c.level || d.Properties["problem.severity"] != c.problem {
			t.Errorf("%s: descriptor %+v", c.sev, d)
		}

		if _, has := d.Properties["security-severity"]; has != (c.secsev != "") {
			t.Errorf("%s: descriptor security-severity present = %v", c.sev, has)
		}
	}

	f := oneFinding()
	f.Severity = "severe"

	// With rule metadata the descriptor has a known severity, so the refusal
	// must come from the finding itself.
	for name, opts := range map[string]Options{"no metadata": {}, "rule metadata": {Rules: exampleRules()}} {
		if _, err := Render(oneResult(f), opts); !errors.Is(err, ErrSeverity) {
			t.Errorf("unknown severity, %s: err = %v, want ErrSeverity", name, err)
		}
	}
}

// TestFingerprints: both partial fingerprints for every result; a malformed
// fingerprint is refused.
func TestFingerprints(t *testing.T) {
	t.Parallel()

	res := loadResult(t)
	l := decodeLog(t, renderExample(t))

	for i, r := range l.Runs[0].Results {
		fp := allFindings(res)[i].Fingerprint
		want := map[string]string{"secrunaFingerprint/v1": fp, "primaryLocationLineHash": fp[7:39] + ":1"}

		if !reflect.DeepEqual(r.PartialFingerprints, want) {
			t.Errorf("%s: partialFingerprints = %v, want %v", r.RuleID, r.PartialFingerprints, want)
		}
	}

	for _, fp := range []string{"", "sha256:abc", "md5:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("G", 64)} {
		f := oneFinding()
		f.Fingerprint = fp

		if _, err := Render(oneResult(f), Options{}); !errors.Is(err, ErrFingerprint) {
			t.Errorf("fingerprint %q: err = %v, want ErrFingerprint", fp, err)
		}
	}
}

// TestMessageCut: message.text is at most 1,000 characters, with a visible
// count of what was cut.
func TestMessageCut(t *testing.T) {
	t.Parallel()

	f := oneFinding()
	f.Message = strings.Repeat("é", 2000)

	out, err := Render(oneResult(f), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	text := decodeLog(t, out).Runs[0].Results[0].Message.Text
	full := utf8.RuneCountInString(f.Title + ". " + f.Message)

	n := utf8.RuneCountInString(text)
	if n > 1000 {
		t.Fatalf("message.text has %d characters", n)
	}

	kept := strings.SplitN(text, "…[+", 2)
	if len(kept) != 2 || !strings.HasSuffix(text, "]") {
		t.Fatalf("message.text has no visible cut marker")
	}

	var removed int
	if _, err := fmt.Sscanf(kept[1], "%d]", &removed); err != nil {
		t.Fatalf("suffix: %v", err)
	}

	if utf8.RuneCountInString(kept[0])+removed != full {
		t.Errorf("kept %d + removed %d != %d", utf8.RuneCountInString(kept[0]), removed, full)
	}
}

// TestOneRunPerUnit: each unit has its own run, rules, category, results,
// diagnostics and not-assessed entries; a unit without findings still has a
// run; user-scope findings are left out (scan-engine §6.1).
func TestOneRunPerUnit(t *testing.T) {
	t.Parallel()

	a, b, user := oneFinding(), oneFinding(), oneFinding()
	b.ID, b.RuleID, b.Unit = "f_000000000002", "SCN-502", "github.com/acme/lib"
	user.ID, user.Scope, user.Location.Path = "f_000000000003", "user", "~/.claude/settings.json"

	res := oneResult(a, b, user)
	res.Units = json.RawMessage(`[{"id":"github.com/acme/app"},{"id":"github.com/acme/lib"},{"id":"github.com/acme/empty"}]`)
	res.Diagnostics = []schema.Diagnostic{
		{Code: "parse_error", Class: "error", Unit: "github.com/acme/lib", Path: "x.json", Line: 2, Message: "bad"},
		{Code: "odd", Class: "unknown_class", Message: "no unit"},
	}
	res.NotAssessed = []schema.NotAssessed{
		{ASI: "ASI07", Reason: "no_rule_in_version"},
		{RuleID: "SCN-501", Unit: "github.com/acme/lib", Reason: "input_unparsed"},
		{RuleID: "SCN-501", Unit: "github.com/acme/lib", Path: "y.json", Reason: "input_unparsed"},
	}

	out, err := Render(res, Options{Category: "custom"})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if err := validateOASIS(t, out); err != nil {
		t.Fatalf("validate: %v", err)
	}

	l := decodeLog(t, out)
	if len(l.Runs) != 3 {
		t.Fatalf("runs = %d, want 3", len(l.Runs))
	}

	app, lib, empty := l.Runs[0], l.Runs[1], l.Runs[2]

	if app.AutomationDetails.ID != "custom/github.com/acme/app/" || lib.AutomationDetails.ID != "custom/github.com/acme/lib/" {
		t.Errorf("categories %q %q", app.AutomationDetails.ID, lib.AutomationDetails.ID)
	}

	if len(app.Results) != 1 || app.Results[0].RuleID != "SCN-101" || len(app.Tool.Driver.Rules) != 1 {
		t.Errorf("app run: %+v", app)
	}

	if len(lib.Results) != 1 || lib.Results[0].RuleID != "SCN-502" || lib.Results[0].RuleIndex != 0 {
		t.Errorf("lib run: %+v", lib.Results)
	}

	if len(empty.Results) != 0 || empty.Results == nil || len(empty.Tool.Driver.Rules) != 0 {
		t.Errorf("empty run: %+v", empty)
	}

	if n := len(lib.Invocations[0].Notifications); n != 2 {
		t.Errorf("lib notifications = %d, want 2", n)
	}

	if n := len(app.Invocations[0].Notifications); n != 1 || app.Invocations[0].Notifications[0].Level != "error" {
		t.Errorf("app notifications = %+v (unknown class must be error)", app.Invocations[0].Notifications)
	}

	if got := lib.Properties["secruna"].NotAssessed; !reflect.DeepEqual(got, []string{"ASI07", "SCN-501"}) {
		t.Errorf("lib not_assessed = %v", got)
	}

	if got := app.Properties["secruna"].NotAssessed; !reflect.DeepEqual(got, []string{"ASI07"}) {
		t.Errorf("app not_assessed = %v", got)
	}
}

// TestIncompleteRunNotSuccessful: a run that is not complete, or whose run
// record is unreadable, is never reported as a successful execution.
func TestIncompleteRunNotSuccessful(t *testing.T) {
	t.Parallel()

	for _, run := range []string{`{"complete":false,"exit_code":3}`, `{}`, `null`} {
		res := oneResult(oneFinding())
		res.Run = json.RawMessage(run)

		out, err := Render(res, Options{})
		if err != nil {
			t.Fatalf("%s: %v", run, err)
		}

		if decodeLog(t, out).Runs[0].Invocations[0].ExecutionSuccessful {
			t.Errorf("run %s: executionSuccessful", run)
		}
	}
}

// TestRefusesBadInput: a nil result, a result without readable units and more
// than 20 units are errors, each with its own reason.
func TestRefusesBadInput(t *testing.T) {
	t.Parallel()

	if _, err := Render(nil, Options{}); !errors.Is(err, ErrNoResult) {
		t.Errorf("nil result: err = %v, want ErrNoResult", err)
	}

	for _, units := range []string{"", "null", `[]`, `{}`, `[{"id":""}]`} {
		noUnits := oneResult()
		noUnits.Units = json.RawMessage(units)

		if _, err := Render(noUnits, Options{}); !errors.Is(err, ErrNoUnits) {
			t.Errorf("units %q: err = %v, want ErrNoUnits", units, err)
		}
	}

	many := oneResult()

	var units []string
	for i := range 21 {
		units = append(units, fmt.Sprintf(`{"id":"u%d"}`, i))
	}

	many.Units = json.RawMessage("[" + strings.Join(units, ",") + "]")

	if _, err := Render(many, Options{}); !errors.Is(err, ErrTooManyRuns) {
		t.Errorf("21 units: err = %v, want ErrTooManyRuns", err)
	}
}

// TestDeterministic: two renders are byte-identical.
func TestDeterministic(t *testing.T) {
	t.Parallel()

	if a, b := renderExample(t), renderExample(t); !bytes.Equal(a, b) {
		t.Fatal("two renders differ")
	}
}

// TestDescriptorMapping: the cuts of name (255), shortDescription and
// fullDescription (1,024), the 10-tag cap, the PascalCase name derived from
// the title and help.markdown with every part (scan-engine §6.1).
func TestDescriptorMapping(t *testing.T) {
	t.Parallel()

	asi := make([]string, 12)
	for i := range asi {
		asi[i] = fmt.Sprintf("ASI%02d", i+1)
	}

	long := Rule{
		ID: "SCN-101", Name: strings.Repeat("A", 300), Title: strings.Repeat("T", 2000), Checks: strings.Repeat("C", 1500),
		Rationale: "Hooks run code.", FalsePositives: "A tracked script.", Remediation: "Remove the hook.",
		References: []string{"https://example.com/a", "https://example.com/b"},
		Severity:   "high", Confidence: "medium", Target: "claude-code", ASI: asi,
	}

	derived := Rule{ID: "SCN-101", Title: "repository hooks: run code", Remediation: "Remove the hook.", Severity: "low"}

	tests := []struct {
		name                string
		rule                Rule
		wantName, wantShort string
		wantFull, wantMD    string
		wantTags            []any
	}{
		{
			name: "cuts and caps", rule: long,
			wantName:  strings.Repeat("A", 249) + "…[+51]",
			wantShort: strings.Repeat("T", 1017) + "…[+983]",
			wantFull:  strings.Repeat("C", 1017) + "…[+483]",
			wantMD: "**Why.** Hooks run code.\n\n**False positives.** A tracked script.\n\n**Fix.** Remove the hook.\n\n" +
				"**References.**\n\n- https://example.com/a\n- https://example.com/b",
			wantTags: []any{"security", "secruna", "claude-code", "asi01", "asi02", "asi03", "asi04", "asi05", "asi06", "asi07"},
		},
		{
			name: "derived name", rule: derived,
			wantName: "RepositoryHooksRunCode", wantShort: "repository hooks: run code", wantFull: "repository hooks: run code",
			wantMD:   "**Fix.** Remove the hook.\n\nRun `secruna rules show SCN-101` for the rationale and false-positive notes.",
			wantTags: []any{"security", "secruna", "claude-code", "asi05"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Render(oneResult(oneFinding()), Options{Rules: map[string]Rule{"SCN-101": tc.rule}})
			if err != nil {
				t.Fatalf("Render: %v", err)
			}

			d := decodeLog(t, out).Runs[0].Tool.Driver.Rules[0]

			if d.Name != tc.wantName || utf8.RuneCountInString(d.Name) > 255 {
				t.Errorf("name = %q (%d characters), want %q", d.Name, utf8.RuneCountInString(d.Name), tc.wantName)
			}

			if d.ShortDescription.Text != tc.wantShort || d.FullDescription.Text != tc.wantFull {
				t.Errorf("short, full = %d, %d characters; want %q, %q",
					utf8.RuneCountInString(d.ShortDescription.Text), utf8.RuneCountInString(d.FullDescription.Text), tc.wantShort, tc.wantFull)
			}

			if d.Help.Markdown != tc.wantMD || d.Help.Text != "Remove the hook." {
				t.Errorf("help = %+v, want markdown %q", d.Help, tc.wantMD)
			}

			if got := d.Properties["tags"]; !reflect.DeepEqual(got, tc.wantTags) {
				t.Errorf("tags = %v, want %v", got, tc.wantTags)
			}
		})
	}
}

// TestCustomRuleHelp: secruna rules show knows the built-in rules only, so the
// help of a custom rule points to its rule file.
func TestCustomRuleHelp(t *testing.T) {
	t.Parallel()

	f := oneFinding()
	f.RuleID, f.Custom = "ACME-001", true

	out, err := Render(oneResult(f), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "**Fix.** Remove the hook.\n\nThe rationale and false-positive notes are in the custom rule file that defines ACME-001."
	if got := decodeLog(t, out).Runs[0].Tool.Driver.Rules[0].Help.Markdown; got != want {
		t.Errorf("help.markdown = %q, want %q", got, want)
	}
}

// TestRelatedLocations: related_locations first, then the locations of
// related[] findings of the run, at most 10, ids 1…n, the message naming the
// label or the relation; a location that is not unit-relative and a related
// finding outside the run are left out (scan-engine §6.1).
func TestRelatedLocations(t *testing.T) {
	t.Parallel()

	b := oneFinding()
	b.ID, b.RuleID, b.Fingerprint = "f_000000000002", "SCN-602", "sha256:"+strings.Repeat("cd", 32)
	b.Location = schema.Location{Path: ".github/workflows/ci.yml", StartLine: 21, EndLine: 22}

	c := oneFinding()
	c.ID, c.RuleID, c.Fingerprint = "f_000000000003", "SCN-501", "sha256:"+strings.Repeat("ef", 32)
	c.Location = schema.Location{Path: ".mcp.json", StartLine: 7, EndLine: 7}

	loc := func(id int, msg, path string, line int) Location {
		return Location{
			ID: id, Message: &Text{Text: msg},
			PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: path, URIBaseID: "%SRCROOT%"}, Region: &Region{StartLine: line}},
		}
	}

	capped := oneFinding()
	capped.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: "/etc/absolute.json", StartLine: 1}, Label: "absolute"}}

	var wantCapped []Location

	for i := range 12 {
		label, text := fmt.Sprintf("label %d", i+1), fmt.Sprintf("Related location: label %d", i+1)
		if i == 0 {
			label, text = "", "Related location"
		}

		path := fmt.Sprintf("dir/f%02d.json", i+1)
		capped.RelatedLocations = append(capped.RelatedLocations,
			schema.RelatedLocation{Location: schema.Location{Path: path, StartLine: i + 1}, Label: label})

		if i < 10 {
			wantCapped = append(wantCapped, loc(i+1, text, path, i+1))
		}
	}

	capped.Related = []schema.Related{{RuleID: "SCN-602", Fingerprint: b.Fingerprint, Relation: "combined_with"}}

	mixed := oneFinding()
	mixed.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: "dir/x.json", StartLine: 4}, Label: "unprotected"}}
	mixed.Related = []schema.Related{
		{RuleID: "SCN-602", Fingerprint: b.Fingerprint, Relation: "combined_with"},
		{RuleID: "SCN-999", Fingerprint: "sha256:" + strings.Repeat("01", 32), Relation: "combined_with"},
		{RuleID: "SCN-501", Fingerprint: c.Fingerprint, Relation: "source_of"},
		{RuleID: "SCN-602", Fingerprint: b.Fingerprint, Relation: "unknown"},
	}

	tests := []struct {
		name string
		f    schema.Finding
		want []Location
	}{
		{"capped at 10", capped, wantCapped},
		{"relations", mixed, []Location{
			loc(1, "Related location: unprotected", "dir/x.json", 4),
			loc(2, "Combined with SCN-602", ".github/workflows/ci.yml", 21),
			loc(3, "Source of SCN-501", ".mcp.json", 7),
			loc(4, "Related to SCN-602", ".github/workflows/ci.yml", 21),
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := Render(oneResult(tc.f, b, c), Options{})
			if err != nil {
				t.Fatalf("Render: %v", err)
			}

			got := decodeLog(t, out).Runs[0].Results[0].RelatedLocations
			if !reflect.DeepEqual(got, tc.want) {
				gb, _ := json.MarshalIndent(got, "", " ")
				wb, _ := json.MarshalIndent(tc.want, "", " ")
				t.Errorf("relatedLocations\n got: %s\nwant: %s", gb, wb)
			}
		})
	}
}

// TestUnreadableMembersNotified: an absent or unreadable tool, run
// or coverage member is named in a notification and the invocation is not
// successful; a readable result has no such notification.
func TestUnreadableMembersNotified(t *testing.T) {
	t.Parallel()

	const code = "sarif_input_unreadable"

	out, err := Render(oneResult(oneFinding()), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	for _, n := range decodeLog(t, out).Runs[0].Invocations[0].Notifications {
		if n.Descriptor.ID == code {
			t.Fatalf("readable result notified: %+v", n)
		}
	}

	for _, member := range []string{"tool", "run", "coverage"} {
		for _, raw := range []string{`"x"`, `[1]`, ``, `null`} {
			res := oneResult(oneFinding())

			switch member {
			case "tool":
				res.Tool = json.RawMessage(raw)
			case "run":
				res.Run = json.RawMessage(raw)
			default:
				res.Coverage = json.RawMessage(raw)
			}

			out, err := Render(res, Options{})
			if err != nil {
				t.Fatalf("%s %q: Render: %v", member, raw, err)
			}

			inv := decodeLog(t, out).Runs[0].Invocations[0]
			if inv.ExecutionSuccessful {
				t.Errorf("%s %q: executionSuccessful", member, raw)
			}

			found := slices.ContainsFunc(inv.Notifications, func(n Notification) bool {
				return n.Descriptor.ID == code && n.Level == "error" && strings.Contains(n.Message.Text, member)
			})
			if !found {
				t.Errorf("%s %q: no %s notification naming the member: %+v", member, raw, code, inv.Notifications)
			}

			if err := validateOASIS(t, out); err != nil {
				t.Errorf("%s %q: invalid SARIF: %v", member, raw, err)
			}
		}
	}
}

// TestURIsArePercentEncoded: a unit-relative path becomes a valid
// uri-reference: reserved and unsafe characters are percent-encoded, a colon
// in a file name is encoded rather than refused, and a drive letter or an
// empty or dot segment is still refused.
func TestURIsArePercentEncoded(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		".claude/settings.json":  ".claude/settings.json",
		"dir/a b#c%d|e`f?.json":  "dir/a%20b%23c%25d%7Ce%60f%3F.json",
		"notes/a:b.md":           "notes/a%3Ab.md",
		"ab:c.md":                "ab%3Ac.md",
		"src/\u00e9t\u00e9.json": "src/%C3%A9t%C3%A9.json",
	} {
		f := oneFinding()
		f.Location.Path = path
		f.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: path, StartLine: 1}, Label: "same"}}

		out, err := Render(oneResult(f), Options{})
		if err != nil {
			t.Errorf("%q: Render: %v", path, err)
			continue
		}

		r := decodeLog(t, out).Runs[0].Results[0]
		if got := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != want {
			t.Errorf("%q: uri = %q, want %q", path, got, want)
		}

		if got := r.RelatedLocations[0].PhysicalLocation.ArtifactLocation.URI; got != want {
			t.Errorf("%q: related uri = %q, want %q", path, got, want)
		}

		if err := validateOASIS(t, out); err != nil {
			t.Errorf("%q: invalid SARIF: %v", path, err)
		}
	}

	for _, p := range []string{"C:/x/settings.json", "c:settings.json", "a//b.json", "./a.json", "a/./b.json", "a/"} {
		f := oneFinding()
		f.Location.Path = p

		if _, err := Render(oneResult(f), Options{}); !errors.Is(err, ErrPath) {
			t.Errorf("path %q: err = %v, want ErrPath", p, err)
		}
	}
}

// TestHostileNames (SEC-14): the hostile-names fixture renders to
// a valid SARIF file in which no string from scanned content is longer than
// 512 characters (message.text and help: 1,000) and no control character is
// raw.
func TestHostileNames(t *testing.T) {
	t.Parallel()

	var res schema.Result
	if err := json.Unmarshal(readFile(t, "../../../testdata/fixtures/hostile-names/result.json"), &res); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	// The findings carry the plain unit id; the unit list has the hostile one.
	// Use the hostile id so that it reaches automationDetails.id.
	units, err := unitIDs(res.Units)
	if err != nil || len(units) != 1 {
		t.Fatalf("fixture units: %v %v", units, err)
	}

	for i := range res.Findings {
		res.Findings[i].Unit = units[0]
	}

	long := strings.Repeat("y", 10000)
	res.Findings[0].RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: "README.md", StartLine: 1}, Label: long}}
	res.Findings[0].Evidence = json.RawMessage(`{"key":"` + long + `","n":1}`)
	res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{Code: "parse_error", Class: "warning", Message: long})
	supp := res.Findings[3]
	supp.ID = "f_hostile_supp"
	res.Suppressed = append(res.Suppressed, schema.Suppressed{Finding: supp, Suppression: schema.Suppression{Rule: supp.RuleID, Reason: long, Source: "scan.yaml"}})

	out, err := Render(&res, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if err := validateOASIS(t, out); err != nil {
		t.Errorf("invalid SARIF: %v", err)
	}

	// SEC-14: JSON encoding only, so C0 characters are escaped; DEL and C1
	// are legal JSON and stay as data.
	if bytes.ContainsFunc(out, func(r rune) bool { return r < 0x20 && r != '\n' }) {
		t.Error("raw C0 control character in the output")
	}

	if bytes.Contains(out, []byte(strings.Repeat("x", 513))) || bytes.Contains(out, []byte(strings.Repeat("y", 513))) {
		t.Error("a 10,000-character value was not cut at 512")
	}

	var walk func(k string, v any)

	walk = func(k string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for kk, e := range x {
				walk(kk, e)
			}
		case []any:
			for _, e := range x {
				walk(k, e)
			}
		case string:
			limit := 512
			if k == "text" || k == "markdown" {
				limit = maxMessage
			}

			if n := utf8.RuneCountInString(x); n > limit && k != "uri" {
				t.Errorf("%s: %d characters, limit %d", k, n, limit)
			}
		}
	}
	walk("", decodeAny(t, out))
}

// syntheticKey is an OpenAI-style key built at run time, never a real one.
func syntheticKey() string {
	return "sk-" + "proj-" + strings.Repeat("Q7vR2mX9pL4k", 4)
}

// TestScannedTextRedacted: a secret in the title, message,
// related-location label, suppression justification or diagnostic message
// does not reach the SARIF file; its redacted form does.
func TestScannedTextRedacted(t *testing.T) {
	t.Parallel()

	key := syntheticKey()
	if len(secrets.Detect(key, "")) == 0 {
		t.Fatal("negative control: the synthetic key is not detected")
	}

	f := oneFinding()
	f.Title = "Hook with " + key
	f.Message = "The hook sends " + key + "."
	f.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: "a.json", StartLine: 2}, Label: "token " + key}}

	s := oneFinding()
	s.ID = "f_000000000002"
	s.Title = "Hooks"
	s.Fingerprint = "sha256:" + strings.Repeat("cd", 32)

	res := oneResult(f)
	res.Suppressed = []schema.Suppressed{{Finding: s, Suppression: schema.Suppression{Rule: "SCN-101", Reason: "rotated " + key, Source: "scan.yaml"}}}
	res.Diagnostics = []schema.Diagnostic{{Code: "parse_error", Class: "warning", Message: "near " + key}}

	out, err := Render(res, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if bytes.Contains(out, []byte(key)) || len(secrets.Detect(string(out), "")) != 0 {
		t.Fatal("secret reached the SARIF file")
	}

	// message, label, justification, notification, and the descriptor's
	// name, short and full description derived from the title.
	if got := bytes.Count(out, []byte("REDACTED")); got < 5 {
		t.Errorf("%d redaction markers, want at least 5", got)
	}
}

// TestTagsUnique: properties.tags has no duplicate, so that the
// schema's uniqueItems holds, whatever the target and ASI list.
func TestTagsUnique(t *testing.T) {
	t.Parallel()

	rules := map[string]Rule{"SCN-101": {
		Title: "Hooks", Severity: "high", Confidence: "high", Remediation: "Remove.",
		Target: "security", ASI: []string{"ASI05", "asi05", "ASI05", "SECRUNA"},
	}}

	out, err := Render(oneResult(oneFinding()), Options{Rules: rules})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	tags := decodeLog(t, out).Runs[0].Tool.Driver.Rules[0].Properties["tags"]
	if want := []any{"security", "secruna", "asi05"}; !reflect.DeepEqual(tags, want) {
		t.Errorf("tags = %v, want %v", tags, want)
	}

	if err := validateOASIS(t, out); err != nil {
		t.Errorf("invalid SARIF: %v", err)
	}
}
