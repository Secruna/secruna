// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// reportPolicyHash is the policy hash the documentation example prints; the examples
// were not generated from this engine, so the test sets it on the fixture.
const (
	reportPolicyHash = "sha256:549f8def59b521b9e6fc26f4df34ad79003dfa75051c65e5c9fb998737c3ae81"
	reportHome       = "/Volumes/Work/Dev"
	docsCompile      = "../../../docs/examples/compile"
)

// exampleOnePolicy is Example 1 of the policy language in enforce, the document that the
// worked example of the report describes. The baseline template has further rules.
func exampleOnePolicy(t *testing.T) *policy.Compiled {
	t.Helper()
	data, err := os.ReadFile("../../../docs/examples/policy/01-baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"baseline": policy.Digest(data)}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// baselineInput compiles Example 1 in enforce at user scope on the
// macOS fixture for every client (policy-language B.12 worked example).
func baselineInput(t *testing.T) ReportInput {
	t.Helper()
	return reportInput(t, nil)
}

// reportInput is baselineInput with the compiled policy changed by edit
// before the clients are compiled.
func reportInput(t *testing.T, edit func(*policy.Compiled)) ReportInput {
	t.Helper()
	c := exampleOnePolicy(t)
	c.PolicyHash = reportPolicyHash
	if edit != nil {
		edit(c)
	}
	return reportInputFor(t, c)
}

// reportInputFor compiles c for every client at user scope on the macOS fixture.
func reportInputFor(t *testing.T, c *policy.Compiled) ReportInput {
	t.Helper()
	_, o := claudeFixture(t, "baseline")
	o.UserHome, o.StateHome = reportHome, reportHome+"/.secruna"
	cc, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := Cursor(c, CursorOptions{OS: o.OS, Scope: o.Scope, UserHome: o.UserHome, StateHome: o.StateHome, BinaryPath: o.BinaryPath, BuiltinScopes: o.BuiltinScopes})
	if err != nil {
		t.Fatal(err)
	}
	cx, err := Codex(c, CodexOptions{OS: o.OS, Scope: o.Scope, UserHome: o.UserHome, StateHome: o.StateHome, BinaryPath: o.BinaryPath})
	if err != nil {
		t.Fatal(err)
	}
	return ReportInput{
		Policy: c, Name: "baseline", GeneratedAt: "2026-11-22T14:30:57.904Z", SecrunaVersion: "0.1.0", Scope: "user",
		Host:     ReportHost{OS: "darwin", Home: reportHome, Binary: o.BinaryPath, StateHome: o.StateHome},
		Versions: ClientVersions{ClaudeCode: "2.1.327", CursorIDE: "3.21.18", CursorCLI: "2026.11.12-a41c09e", Codex: "0.171.0"},
		Claude:   &cc, Cursor: &cur, Codex: &cx,
	}
}

func readReportFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata/report", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestCompileReportGolden: the baseline report equals the golden JSON and text
// (B.14 row 12, PR-35).
func TestCompileReportGolden(t *testing.T) {
	r, err := BuildReport(baselineInput(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(readReportFixture(t, "compile-report-baseline.json")), string(got)); diff != "" {
		t.Errorf("JSON report (-golden +got):\n%s", diff)
	}
	if diff := cmp.Diff(string(readReportFixture(t, "compile-report-baseline.txt")), r.Text()); diff != "" {
		t.Errorf("text report (-golden +got):\n%s", diff)
	}
}

// homePath is an absolute path below the fixture home; the documentation example
// redacts every home path to "~", padding left as it was.
var (
	homePath  = regexp.MustCompile(regexp.QuoteMeta(reportHome) + `[^\s"]*`)
	tildeRuns = regexp.MustCompile(`~ +`)
)

// TestCompileReportProvenance: the golden files equal the examples under
// docs/examples/compile except for the redacted home paths (the
// only permitted difference between the examples and test fixtures).
func TestCompileReportProvenance(t *testing.T) {
	for _, name := range []string{"compile-report-baseline.json", "compile-report-baseline.txt"} {
		t.Run(name, func(t *testing.T) {
			doc, err := os.ReadFile(filepath.Join(docsCompile, name))
			if err != nil {
				t.Fatal(err)
			}
			redacted := homePath.ReplaceAllString(string(readReportFixture(t, name)), "~")
			want := tildeRuns.ReplaceAllString(string(doc), "~ ")
			if diff := cmp.Diff(want, tildeRuns.ReplaceAllString(redacted, "~ ")); diff != "" {
				t.Fatalf("documentation example differs beyond the home-path redaction (-doc +fixture):\n%s", diff)
			}
		})
	}
}

// reportSchema is the published compile-report schema consumed by report users.
const reportSchema = "../../../schemas/compile-report-v1.schema.json"

func TestCompileReportSchemaPublishedCopy(t *testing.T) {
	published, err := os.ReadFile(reportSchema)
	if err != nil {
		t.Fatal(err)
	}
	design, err := os.ReadFile("../../../docs/schemas/compile-report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(published, design) {
		t.Fatal("published compile-report schema differs from its design copy")
	}
}

// compileReportSchema compiles reportSchema (draft 2020-12) offline.
func compileReportSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	src, err := os.ReadFile(reportSchema)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("file:///compile-report-v1.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("file:///compile-report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}

	return sch
}

// validateReport validates one JSON document against sch.
func validateReport(sch *jsonschema.Schema, b []byte) error {
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return err
	}

	return sch.Validate(v)
}

// TestCompileReportSchema: the produced report, the golden file and the
// documentation example validate against the compile-report-v1 schema.
func TestCompileReportSchema(t *testing.T) {
	sch := compileReportSchema(t)
	r, err := BuildReport(baselineInput(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(docsCompile, "compile-report-baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"produced": got, "golden": readReportFixture(t, "compile-report-baseline.json"), "documentation": doc} {
		if err := validateReport(sch, b); err != nil {
			t.Errorf("%s report: %v", name, err)
		}
	}
	if err := validateReport(sch, []byte(`{"schema":"secruna.compile-report/v1"}`)); err == nil {
		t.Error("an incomplete report validated")
	}
}

// TestCompileReportShippedBaseline: the report of the baseline template as it ships, which has more
// rules than the documentation example, validates against the schema and names every rule of the
// template with its decision and an enforcement on every client.
func TestCompileReportShippedBaseline(t *testing.T) {
	c, _ := claudeFixture(t, "baseline")
	r, err := BuildReport(reportInputFor(t, c))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateReport(compileReportSchema(t), got); err != nil {
		t.Error(err)
	}
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	if example := exampleOnePolicy(t); len(doc.Rules) <= len(example.Layers[len(example.Layers)-1].Rules) {
		t.Fatalf("the template has %d rules, not more than the documentation example", len(doc.Rules))
	}
	for _, rule := range doc.Rules {
		i := slices.IndexFunc(r.Rules, func(rr ReportRule) bool { return rr.RuleID == "user/"+rule.ID })
		if i < 0 {
			t.Errorf("rule %s is absent from the report", rule.ID)
			continue
		}
		rr := r.Rules[i]
		if rr.Decision != string(rule.Then.Decision) {
			t.Errorf("rule %s: decision %s, want %s", rule.ID, rr.Decision, rule.Then.Decision)
		}
		for _, target := range []string{TargetClaudeCode, TargetCursorIDE, TargetCursorCLI, TargetCodex} {
			if e := *rr.PerClient.at(target); e == nil || e.Enforcement == "" {
				t.Errorf("rule %s has no enforcement for %s", rule.ID, target)
			}
		}
		if !strings.Contains(r.Text(), "user/"+rule.ID) {
			t.Errorf("rule %s is absent from the text report", rule.ID)
		}
	}
}

// TestCompileReportRuleIDs: the documentation example names only rules that
// exist in examples/policy/01-baseline.yaml or are built in (RR-42).
func TestCompileReportRuleIDs(t *testing.T) {
	src, err := os.ReadFile("../../../docs/examples/policy/01-baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules    []struct{ ID string } `yaml:"rules"`
		Defaults map[string]any        `yaml:"defaults"`
		MCP      map[string]any        `yaml:"mcp"`
	}
	if err := yaml.Unmarshal(src, &doc); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, b := range builtinRules() {
		known[b.id] = true
	}
	for _, r := range doc.Rules {
		known["user/"+r.ID] = true
	}
	for kind, v := range doc.Defaults {
		if m, ok := v.(map[string]any); ok {
			for key := range m {
				known["default/"+kind+"."+key] = true
			}
		} else {
			known["default/"+kind] = true
		}
	}
	for key := range doc.MCP {
		known["default/mcp."+key] = true
	}
	b, err := os.ReadFile(filepath.Join(docsCompile, "compile-report-baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Rules []struct {
			RuleID string `json:"rule_id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Rules) == 0 {
		t.Fatal("no rules in the documentation example")
	}
	for _, r := range report.Rules {
		if !known[r.RuleID] {
			t.Errorf("rule %s exists neither in 01-baseline.yaml nor among the built-in rules", r.RuleID)
		}
	}
}

// TestCompileReportFailClosed: absent input refuses the report; a client
// version that cannot fail closed is named in targets and warnings (SEC-23).
func TestCompileReportFailClosed(t *testing.T) {
	in := baselineInput(t)
	in.Policy = nil
	if _, err := BuildReport(in); !errors.Is(err, ErrInput) {
		t.Fatalf("nil policy: want ErrInput, got %v", err)
	}
	in = baselineInput(t)
	in.Policy.PolicyMode = policy.Mode("")
	if _, err := BuildReport(in); !errors.Is(err, ErrInput) {
		t.Fatalf("unknown mode: want ErrInput, got %v", err)
	}
	for _, version := range []string{"", "2.1.280"} {
		in = baselineInput(t)
		in.Versions.ClaudeCode = version
		r, err := BuildReport(in)
		if err != nil {
			t.Fatal(err)
		}
		if r.Targets[0].Client != "claude-code" || r.Targets[0].FailClosed {
			t.Errorf("version %q: Claude Code target %+v, want fail_closed false", version, r.Targets[0])
		}
		if !slices.ContainsFunc(r.Warnings, func(w string) bool {
			return strings.HasPrefix(w, "claude-code:") && strings.Contains(w, "lets the call run")
		}) {
			t.Errorf("version %q: no fail-open warning for claude-code in %q", version, r.Warnings)
		}
	}
}

// TestCompileReportUserNative: the native deny entries of user `blocked` rules
// are counted for the user rule (hook+native), not for builtin/secrets-read
// or another built-in rule (B.12 per_client enforcement).
func TestCompileReportUserNative(t *testing.T) {
	base, err := BuildReport(baselineInput(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := BuildReport(reportInput(t, func(c *policy.Compiled) {
		c.Scopes["migrations"] = []string{"~/acme/**"}
		last := &c.Layers[len(c.Layers)-1]
		last.Rules = append(last.Rules,
			policy.CompiledRule{ID: "user/no-push", When: json.RawMessage(`{"kind":["shell"],"program":["git"],"subcommand":["push"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
			policy.CompiledRule{ID: "user/migrations", When: json.RawMessage(`{"kind":["file_write"],"path_in":["migrations"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
		)
	}))
	if err != nil {
		t.Fatal(err)
	}
	rules := func(r *Report) map[string]ReportRule {
		m := map[string]ReportRule{}
		for _, rr := range r.Rules {
			m[rr.RuleID] = rr
		}
		return m
	}
	before, after := rules(base), rules(r)
	for _, id := range []string{"builtin/secrets-read", "builtin/guard-files-write", "builtin/guard-commands"} {
		if diff := cmp.Diff(before[id].PerClient, after[id].PerClient); diff != "" {
			t.Errorf("%s changed by user rules (-baseline +with user rules):\n%s", id, diff)
		}
	}
	for _, tc := range []struct {
		id, target, mapping string
		count               int
	}{
		{"user/no-push", TargetClaudeCode, "shell-prefix-deny", 2},
		{"user/no-push", TargetCursorCLI, "shell-prefix-deny", 1},
		{"user/no-push", TargetCodex, "exec-policy-forbidden", 1},
		{"user/migrations", TargetClaudeCode, "protected-path-deny", 1},
		{"user/migrations", TargetCursorCLI, "protected-path-deny", 1},
	} {
		rr, ok := after[tc.id]
		if !ok {
			t.Fatalf("%s absent from the report", tc.id)
		}
		e := *rr.PerClient.at(tc.target)
		if e.Enforcement != "hook+native" || len(e.Native) != 1 || e.Native[0].Mapping != tc.mapping || e.Native[0].Count != tc.count {
			t.Errorf("%s on %s: %+v, want hook+native %s x%d", tc.id, tc.target, e, tc.mapping, tc.count)
		}
	}
	if e := after["user/migrations"].PerClient.CursorIDE; e.Enforcement != "hook" {
		t.Errorf("user/migrations on cursor-ide: %+v, want hook (the IDE has no deny list)", e)
	}
}

// TestWriteReport writes state/compile-report.json below the state home.
func TestWriteReport(t *testing.T) {
	r, err := BuildReport(baselineInput(t))
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := WriteReport(home, r); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(home, "state", "compile-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(readReportFixture(t, "compile-report-baseline.json")), string(got)); diff != "" {
		t.Errorf("written report (-golden +got):\n%s", diff)
	}
	if err := WriteReport("relative", r); err == nil {
		t.Error("relative state home: want an error")
	}
}

// TestReportSystemScopeUnverified (B.14 row 7): at system scope the
// compile report marks N15-N18 and N20 as not verified on a real client in the lock notes, as it
// marks N13; at user scope, where none of them is written, it does not.
func TestReportSystemScopeUnverified(t *testing.T) {
	notes := func(scope string) string {
		in := baselineInput(t)
		in.Scope = scope
		r, err := BuildReport(in)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, l := range r.Locks {
			all = append(all, l.Notes...)
		}
		return strings.Join(all, "\n")
	}
	system, user := notes("system"), notes("user")
	for _, want := range []string{
		"allowManagedHooksOnly (N15)", "allow_managed_hooks_only (N16)", "[features] hooks = true is written (N17)",
		"requiredMinimumVersion is written in the same drop-in (N18)", "identity (N20)",
	} {
		if !strings.Contains(system, want+"; not verified on a real client") {
			t.Errorf("system scope: no not-verified note for %q in\n%s", want, system)
		}
		if strings.Contains(user, want) {
			t.Errorf("user scope: note for %q, where the setting is not written", want)
		}
	}
}
