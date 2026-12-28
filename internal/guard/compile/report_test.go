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

// compiledRule is a user rule in enforce with the matcher when.
func compiledRule(id, when string, decision policy.Decision) policy.CompiledRule {
	return policy.CompiledRule{ID: id, When: json.RawMessage(when), Then: policy.CompiledThen{Decision: decision}, Mode: policy.ModeEnforce}
}

// reportWithRules builds the baseline report with rules added to the user layer and returns its
// rows by rule id.
func reportWithRules(t *testing.T, scopes map[string][]string, rules ...policy.CompiledRule) map[string]ReportRule {
	t.Helper()
	r, err := BuildReport(reportInput(t, func(c *policy.Compiled) {
		for name, globs := range scopes {
			c.Scopes[name] = globs
		}
		last := &c.Layers[len(c.Layers)-1]
		last.Rules = append(last.Rules, rules...)
	}))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]ReportRule{}
	for _, rr := range r.Rules {
		rows[rr.RuleID] = rr
	}
	return rows
}

// TestCompileReportUnknownVersions: a report for clients of unknown version omits the version and
// validates against the schema.
func TestCompileReportUnknownVersions(t *testing.T) {
	in := baselineInput(t)
	in.Versions = ClientVersions{}
	r, err := BuildReport(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateReport(compileReportSchema(t), b); err != nil {
		t.Errorf("report with unknown client versions: %v", err)
	}
	if bytes.Contains(b, []byte(`"version": ""`)) {
		t.Error("an unknown version is written as an empty string")
	}
}

// TestCompileReportCodexBlockedGaps: Codex sends no hook event for file reads and hosted web
// search, so a block of these is not enforceable there, like ask; the other clients enforce it.
func TestCompileReportCodexBlockedGaps(t *testing.T) {
	r, err := BuildReport(reportInput(t, func(c *policy.Compiled) {
		d := c.Defaults[len(c.Defaults)-1]
		for _, key := range []string{"file_read.elsewhere", "file_write.elsewhere", "net_fetch"} {
			d[key] = policy.DecisionBlocked
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"default/file_read.elsewhere": "not enforceable", "default/net_fetch": "not enforceable", "default/file_write.elsewhere": "hook",
	}
	for _, rr := range r.Rules {
		codex, ok := want[rr.RuleID]
		if !ok {
			continue
		}
		delete(want, rr.RuleID)
		if e := rr.PerClient.Codex; e.Enforcement != codex || (codex == "not enforceable") != (len(e.Notes) > 0) {
			t.Errorf("%s on codex: %+v, want %s with its reason", rr.RuleID, *e, codex)
		}
		if e := rr.PerClient.ClaudeCode; e.Enforcement != "hook" {
			t.Errorf("%s on claude-code: %+v, want hook", rr.RuleID, *e)
		}
	}
	if len(want) > 0 {
		t.Errorf("rows absent from the report: %v", want)
	}
}

// TestCompileReportRuleKinds: the notes of a user rule follow every kind its matcher can match,
// and a rule is not enforceable on Codex only when all of them are.
func TestCompileReportRuleKinds(t *testing.T) {
	const (
		hookOnly = "no native setting is written for this rule; the hook alone enforces it"
		shell    = "needs shell classification and path scopes; no native equivalent"
	)
	codexRead, codexFetch := askEnforcement(TargetCodex, "file_read").Notes[0], askEnforcement(TargetCodex, "net_fetch").Notes[0]
	rows := reportWithRules(
		t, nil,
		compiledRule("user/ask-files", `{"kind":["file_read","file_write"],"path_in":["workspace"]}`, policy.DecisionAsk),
		compiledRule("user/ask-any", `{"branch":["main"]}`, policy.DecisionAsk),
		compiledRule("user/ask-program", `{"program":["terraform"]}`, policy.DecisionAsk),
		compiledRule("user/ask-tool", `{"mcp":{"server":["docs"]}}`, policy.DecisionAsk),
		compiledRule("user/block-tool", `{"kind":["mcp_call"],"mcp":{"server":["docs"]}}`, policy.DecisionBlocked),
		compiledRule("user/block-read-fetch", `{"kind":["file_read","net_fetch"]}`, policy.DecisionBlocked),
		compiledRule("user/block-read-shell", `{"kind":["file_read","shell"],"path_not_in":["workspace"]}`, policy.DecisionBlocked),
	)
	for _, tc := range []struct {
		id, target, enforcement string
		notes                   []string
	}{
		{"user/ask-files", TargetClaudeCode, "hook", []string{askClaude}},
		{"user/ask-files", TargetCursorIDE, "hook", []string{askCursorRead, askCursorOther}},
		{"user/ask-files", TargetCodex, "hook", []string{codexRead, askCodex}},
		{"user/ask-any", TargetCursorCLI, "hook", []string{askCursorShell, askCursorRead, askCursorOther, askCursorMCP}},
		{"user/ask-any", TargetCodex, "hook", []string{askCodex, codexRead, codexFetch}},
		{"user/ask-program", TargetCursorIDE, "hook", []string{askCursorShell}},
		{"user/ask-tool", TargetCursorIDE, "hook", []string{askCursorMCP}},
		{"user/block-tool", TargetClaudeCode, "hook", []string{hookOnly}},
		{"user/block-tool", TargetCodex, "hook", []string{hookOnly}},
		{"user/block-read-fetch", TargetCursorIDE, "hook", []string{hookOnly}},
		{"user/block-read-fetch", TargetCodex, "not enforceable", []string{codexRead, codexFetch}},
		{"user/block-read-shell", TargetCodex, "hook", []string{codexRead, hookOnly}},
		{"user/no-destructive-outside-workspace", TargetCodex, "hook", []string{shell}},
	} {
		rr, ok := rows[tc.id]
		if !ok {
			t.Fatalf("%s absent from the report", tc.id)
		}
		if diff := cmp.Diff(&Enforcement{Enforcement: tc.enforcement, Notes: tc.notes}, *rr.PerClient.at(tc.target)); diff != "" {
			t.Errorf("%s on %s (-want +got):\n%s", tc.id, tc.target, diff)
		}
	}
}

// TestCompileReportNativeOwner: a native entry is counted for the rule that wrote it: not for a
// rule with further conditions, which writes none, and not for a built-in rule whose files or
// words the entry or the reason resembles.
func TestCompileReportNativeOwner(t *testing.T) {
	quoting := compiledRule("user/no-push", `{"kind":["shell"],"program":["git"],"subcommand":["push"]}`, policy.DecisionBlocked)
	quoting.Reason = `Same as "Secruna Guard: blocked by rule builtin/guard-uninstall." and blocked by rule builtin/guard-commands.`
	base := reportWithRules(t, nil)
	rows := reportWithRules(
		t, map[string][]string{"editor": {"~/editor/settings.json"}},
		compiledRule("user/no-force-push", `{"kind":["shell"],"program":["git"],"subcommand":["push"],"args_match":["--force"]}`, policy.DecisionBlocked),
		quoting,
		compiledRule("user/editor", `{"kind":["file_read","file_write"],"path_in":["editor"]}`, policy.DecisionBlocked),
	)
	for _, b := range builtinRules() {
		if diff := cmp.Diff(base[b.id].PerClient, rows[b.id].PerClient); diff != "" {
			t.Errorf("%s changed by user rules (-baseline +with user rules):\n%s", b.id, diff)
		}
	}
	for _, tc := range []struct {
		id, target string
		count      int
	}{
		{"user/no-force-push", TargetClaudeCode, 0},
		{"user/no-force-push", TargetCursorCLI, 0},
		{"user/no-force-push", TargetCodex, 0},
		{"user/no-push", TargetClaudeCode, 2},
		{"user/no-push", TargetCursorCLI, 1},
		{"user/no-push", TargetCodex, 1},
		{"user/editor", TargetClaudeCode, 2},
		{"user/editor", TargetCursorCLI, 2},
		{"user/editor", TargetCodex, 0},
	} {
		rr := rows[tc.id]
		n := 0
		for _, native := range (*rr.PerClient.at(tc.target)).Native {
			n += native.Count
		}
		if n != tc.count {
			t.Errorf("%s on %s: %d native entries, want %d", tc.id, tc.target, n, tc.count)
		}
	}
}

// TestCompileReportCodexSystem: at system scope the exec-policy rules of requirements.toml are
// counted per rule like those of rules/secruna.rules at user scope.
func TestCompileReportCodexSystem(t *testing.T) {
	in := reportInput(t, func(c *policy.Compiled) {
		last := &c.Layers[len(c.Layers)-1]
		last.Rules = append(last.Rules, compiledRule("user/no-push", `{"kind":["shell"],"program":["git"],"subcommand":["push"]}`, policy.DecisionBlocked))
	})
	user, err := BuildReport(in)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Codex(in.Policy, CodexOptions{OS: "darwin", Scope: "system", UserHome: reportHome, StateHome: "/var/db/secruna", BinaryPath: in.Host.Binary})
	if err != nil {
		t.Fatal(err)
	}
	in.Scope, in.Claude, in.Cursor, in.Codex = "system", nil, nil, &plan
	system, err := BuildReport(in)
	if err != nil {
		t.Fatal(err)
	}
	native := 0
	for i, rr := range system.Rules {
		want := *user.Rules[i].PerClient.Codex
		want.Native = slices.Clone(want.Native)
		for j := range want.Native {
			want.Native[j].File, want.Native[j].Pointer = "/etc/codex/requirements.toml", "rules.prefix_rules"
			native += want.Native[j].Count
		}
		if diff := cmp.Diff(want, *rr.PerClient.Codex); diff != "" {
			t.Errorf("%s (-user scope +system scope):\n%s", rr.RuleID, diff)
		}
	}
	if native != 8 {
		t.Errorf("%d native rules at system scope, want 7 built-in and 1 user rule", native)
	}
	if text := system.Text(); !strings.Contains(text, "8 prefix_rule (forbidden)") || strings.Contains(text, "permissions.deny") {
		t.Errorf("text form does not name the exec-policy rules of requirements.toml:\n%s", text)
	}
}

// TestCompileReportTextWidth: the separator is as wide as the columns of the selected clients.
func TestCompileReportTextWidth(t *testing.T) {
	in := baselineInput(t)
	in.Claude, in.Cursor = nil, nil
	r, err := BuildReport(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Text(), "\n"+strings.Repeat("-", 57)+"\n") {
		t.Errorf("separator of a one-client report is not 57 dashes:\n%s", r.Text())
	}
}

// lockReport builds the report of a policy that requests every native lock, compiled for the three
// clients at scope.
func lockReport(t *testing.T, scope string) *Report {
	t.Helper()
	c := exampleOnePolicy(t)
	c.PolicyHash = reportPolicyHash
	c.Native.LockBypassModes, c.Native.ManagedHooksOnly = true, true
	c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	in := reportInputFor(t, c)
	_, o := claudeFixture(t, "baseline")
	if scope == "system" {
		o.StateHome = "/var/db/secruna"
	}
	claude, err := ClaudeCode(c, ClaudeOptions{OS: o.OS, Scope: scope, UserHome: reportHome, StateHome: o.StateHome, BinaryPath: o.BinaryPath, BuiltinScopes: o.BuiltinScopes})
	if err != nil {
		t.Fatal(err)
	}
	codex, err := Codex(c, CodexOptions{OS: o.OS, Scope: scope, UserHome: reportHome, StateHome: o.StateHome, BinaryPath: o.BinaryPath})
	if err != nil {
		t.Fatal(err)
	}
	in.Scope, in.Claude, in.Codex = scope, &claude, &codex
	r, err := BuildReport(in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestCompileReportLockOutcome: a requested lock names per client whether its setting is in the
// compiled plan. It counts as written only when every client has it, and never as verified.
func TestCompileReportLockOutcome(t *testing.T) {
	const (
		unverified = "; not verified on this client version"
		noCursor   = "cursor: not written: no setting in files for this lock"
	)
	for _, tc := range []struct {
		scope string
		want  map[string][]string
	}{
		{"user", map[string][]string{
			"bypass_mode":        {"claude-code: written as permissions.disableBypassPermissionsMode" + unverified, noCursor, "codex: not written at user scope: allowed_approval_policies, allowed_sandbox_modes, allowed_permission_profiles"},
			"managed_hooks_only": {"claude-code: not written at user scope: allowManagedHooksOnly", noCursor, "codex: not written at user scope: allow_managed_hooks_only"},
			"mcp_allowlist":      {"claude-code: written as allowedMcpServers" + unverified, noCursor, "codex: not written at user scope: mcp_servers"},
		}},
		{"system", map[string][]string{
			"bypass_mode":        {"claude-code: written as permissions.disableBypassPermissionsMode" + unverified, noCursor, "codex: written as allowed_approval_policies, allowed_sandbox_modes, allowed_permission_profiles" + unverified},
			"managed_hooks_only": {"claude-code: written as allowManagedHooksOnly" + unverified, noCursor, "codex: written as allow_managed_hooks_only" + unverified},
			"mcp_allowlist":      {"claude-code: written as allowedMcpServers" + unverified, noCursor, "codex: written as mcp_servers" + unverified},
		}},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			r := lockReport(t, tc.scope)
			for _, l := range r.Locks {
				if !l.Requested || l.Written == nil || *l.Written {
					t.Errorf("%s: %+v, want requested and not written for every client", l.Lock, l)
				}
				anyWritten := slices.ContainsFunc(tc.want[l.Lock], func(n string) bool { return strings.HasSuffix(n, unverified) })
				if want := map[bool]string{true: "not verified on this client version"}[anyWritten]; l.Verified != want {
					t.Errorf("%s: verified %q, want %q", l.Lock, l.Verified, want)
				}
				for _, want := range tc.want[l.Lock] {
					if !slices.Contains(l.Notes, want) {
						t.Errorf("%s: no note %q in %q", l.Lock, want, l.Notes)
					}
					if !strings.Contains(r.Text(), "  "+l.Lock+": "+want+"\n") {
						t.Errorf("%s: the text form lacks %q", l.Lock, want)
					}
				}
				if strings.Contains(strings.Join(l.Notes, "\n"), "when requested") {
					t.Errorf("%s: conditional note on a requested lock: %q", l.Lock, l.Notes)
				}
			}
			b, err := r.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateReport(compileReportSchema(t), b); err != nil {
				t.Errorf("report with requested locks: %v", err)
			}
		})
	}
}

// TestCompileReportLockWritten: without Cursor every client has the bypass lock at system scope; a
// plan missing any of the Codex constraints is not written.
func TestCompileReportLockWritten(t *testing.T) {
	c := exampleOnePolicy(t)
	c.Native.LockBypassModes = true
	member := ClaudePlan{Elements: []ClaudeElement{{Path: []string{"permissions", "disableBypassPermissionsMode"}, Value: json.RawMessage(`"disable"`)}}}
	modes := TOMLTable{Keys: []TOMLKey{{"allowed_sandbox_modes", `["read-only"]`}}}
	approvals := TOMLTable{Keys: []TOMLKey{{"allowed_approval_policies", `["on-request"]`}}}
	profiles := TOMLTable{Name: "allowed_permission_profiles", Keys: []TOMLKey{{`":read-only"`, "true"}}}
	for _, tc := range []struct {
		name   string
		claude ClaudePlan
		tables []TOMLTable
		want   bool
	}{
		{"both clients", member, []TOMLTable{approvals, modes, profiles}, true},
		{"missing approval policies", member, []TOMLTable{modes, profiles}, false},
		{"missing permission profiles", member, []TOMLTable{approvals, modes}, false},
		{"missing mode constraint", member, []TOMLTable{approvals, profiles}, false},
		{"one Codex form", member, []TOMLTable{modes}, false},
		{"no Claude Code member", ClaudePlan{}, []TOMLTable{approvals, modes, profiles}, false},
	} {
		r, err := BuildReport(ReportInput{Policy: c, GeneratedAt: "-", Scope: "system", Claude: &tc.claude, Codex: &CodexPlan{Files: []CodexFile{{TOML: tc.tables}}}})
		if err != nil {
			t.Fatal(err)
		}
		if l := r.Locks[0]; l.Written == nil || *l.Written != tc.want {
			t.Errorf("%s: %+v, want written %t", tc.name, l, tc.want)
		}
		for _, l := range r.Locks[1:] {
			if l.Requested || l.Written != nil || l.Verified != "" {
				t.Errorf("%s: %+v has an outcome, but was not requested", tc.name, l)
			}
		}
	}
}
