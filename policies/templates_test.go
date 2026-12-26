// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/policy"
)

const rolloutComment = "# Switch to enforce after reading `secruna guard report`."

func TestTemplates(t *testing.T) {
	builtin := loadBuiltin(t)
	options := policy.TestOptions{Builtin: builtin}

	for _, name := range []string{"baseline", "strict"} {
		t.Run(name, func(t *testing.T) {
			file := name + ".yaml"
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			embedded, err := Files.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(data), string(embedded)); diff != "" {
				t.Fatalf("embedded template (-disk +embedded):\n%s", diff)
			}
			data = embedded
			doc, err := policy.Parse(data, policy.Options{File: file, Layer: policy.LayerUser})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("Validate", func(t *testing.T) {
				result := policy.Validate([]policy.Input{{Data: data, File: file, Layer: policy.LayerUser}}, policy.CheckOptions{Builtin: builtin})
				t.Logf("Validate: %d errors, %d embedded tests passed, %d failed", result.Errors, result.TestsPassed, result.TestsFailed)
				if !result.Valid || result.ExitCode != 0 || result.Errors != 0 || result.TestsFailed != 0 || result.TestsPassed != len(doc.Tests) || result.TestsPassed < 12 {
					t.Fatalf("Validate: %+v", result)
				}
			})

			t.Run("Observe", func(t *testing.T) {
				if !strings.HasPrefix(string(data), rolloutComment+"\n") {
					t.Error("missing first-line rollout comment")
				}
				if doc.Mode != policy.ModeObserve {
					t.Fatalf("mode = %q, want observe", doc.Mode)
				}
				for _, rule := range doc.Rules {
					if rule.Mode != "" {
						t.Errorf("rule %s overrides observe mode", rule.ID)
					}
				}
				probe := *doc
				probe.Tests = nil
				for _, tc := range doc.Tests {
					if tc.Name == "example-1-row-12" {
						probe.Tests = append(probe.Tests, tc)
					}
				}
				if len(probe.Tests) != 1 {
					t.Fatal("expected one observe example")
				}
				// Example 1 row 12 (A.12): the embedded case itself states enforced=false.
				if e := probe.Tests[0].Expect.Enforced; e == nil || *e {
					t.Fatal("example-1-row-12 must expect enforced: false")
				}
				results := runTemplateTests(t, &probe, options)
				record := results[0].Record
				// A.7 keeps the computed decision; the runtime maps observe to no_objection.
				if record.Enforced || record.Mode != "observe" || record.Decision != "blocked" || record.Would != nil {
					t.Fatalf("observe outbound: %+v", record)
				}
				t.Log("observe: outbound decision=blocked, mode=observe, enforced=false")
			})

			t.Run("Embedded", func(t *testing.T) {
				// Exactly one embedded case per Example 1 row, with the row's action and decision.
				byName := map[string][]policy.Test{}
				for _, tc := range doc.Tests {
					if strings.HasPrefix(tc.Name, "example-1-row-") {
						byName[tc.Name] = append(byName[tc.Name], tc)
					}
				}
				rows := exampleOne()
				if len(byName) != len(rows) {
					t.Errorf("found %d example-1 row names, want %d", len(byName), len(rows))
				}
				for i, row := range rows {
					rowName := fmt.Sprintf("example-1-row-%02d", i+1)
					cases := byName[rowName]
					if len(cases) != 1 {
						t.Errorf("%s: found %d embedded cases, want 1", rowName, len(cases))
						continue
					}
					want := row.baseline
					if name == "strict" {
						want = row.strict
					}
					if diff := cmp.Diff(row.action, cases[0].Action); diff != "" {
						t.Errorf("%s action (-table +yaml):\n%s", rowName, diff)
					}
					if got := expectDecision(cases[0].Expect); got != want {
						t.Errorf("%s expects %q, Example 1 says %q", rowName, got, want)
					}
				}
				runTemplateTests(t, doc, options)
			})

			t.Run("SwitchToEnforce", func(t *testing.T) {
				// After the switch every case keeps its decision and is enforced.
				probe := *doc
				probe.Mode = policy.ModeEnforce
				probe.Tests = slices.Clone(doc.Tests)
				enforced := true
				for i := range probe.Tests {
					if probe.Tests[i].Expect.Enforced != nil {
						probe.Tests[i].Expect.Enforced = &enforced
					}
				}
				for _, result := range runTemplateTests(t, &probe, options) {
					assertEnforced(t, result)
				}
			})

			t.Run("Enforce", func(t *testing.T) {
				local, unlisted := policy.DecisionAuto, policy.DecisionAsk
				if name == "strict" {
					local, unlisted = policy.DecisionAsk, policy.DecisionBlocked
				}
				cases := []struct {
					name   string
					action policy.TestAction
					want   policy.Decision
				}{
					{"git status", policy.TestAction{Shell: "git status"}, policy.DecisionAuto},
					{"ls", policy.TestAction{Shell: "ls"}, policy.DecisionAuto},
					{"rg foo", policy.TestAction{Shell: "rg foo"}, policy.DecisionAuto},
					{"pnpm test", policy.TestAction{Shell: "pnpm test"}, local},
					{"git commit -m x", policy.TestAction{Shell: "git commit -m x"}, local},
					{"git push", policy.TestAction{Shell: "git push"}, policy.DecisionAsk},
					{"make", policy.TestAction{Shell: "make"}, local},
					{"workspace write", policy.TestAction{Write: "src/main.go"}, local},
					{"unlisted MCP", policy.TestAction{MCP: "acme.create_issue"}, unlisted},
					{"read elsewhere", policy.TestAction{Read: "~/notes/todo.txt"}, policy.DecisionAsk},
					{"write elsewhere", policy.TestAction{Write: "~/notes/todo.txt"}, policy.DecisionAsk},
					{"fetch", policy.TestAction{Fetch: "https://example.com/"}, policy.DecisionAsk},
				}
				for _, tc := range cases {
					t.Run(tc.name, func(t *testing.T) {
						probe := *doc
						probe.Mode = policy.ModeEnforce
						probe.Tests = []policy.Test{{Name: tc.name, Action: tc.action, Expect: policy.Expect{Decision: tc.want}}}
						results := runTemplateTests(t, &probe, options)
						if diff := cmp.Diff(string(tc.want), results[0].Record.Decision); diff != "" {
							t.Fatalf("enforce decision (-want +got):\n%s", diff)
						}
						assertEnforced(t, results[0])
						t.Logf("%s: %s", tc.name, results[0].Record.Decision)
					})
				}
			})

			t.Run("BuiltinProtection", func(t *testing.T) {
				var ids []string
				for _, rule := range doc.Rules {
					ids = append(ids, rule.ID)
				}
				want := []string{"no-destructive-outside-workspace", "installs-ask"}
				if name == "baseline" {
					want = append(want, tunedRules()...)
				}
				if diff := cmp.Diff(want, ids); diff != "" {
					t.Fatalf("template rules (-want +got):\n%s", diff)
				}
				probe := *doc
				probe.Mode = policy.ModeEnforce
				probe.Tests = []policy.Test{
					{Action: policy.TestAction{Read: ".env.example"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/secrets-read"}},
					{Action: policy.TestAction{Write: ".secruna/policy.yaml"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/guard-files-write"}},
					{Action: policy.TestAction{Read: "~/.secruna/state/grants/g1.json"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/guard-files-read-state"}},
					{Action: policy.TestAction{Shell: "secruna guard pause"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/guard-commands"}},
					{Action: policy.TestAction{Shell: "secruna guard status"}, Expect: policy.Expect{Decision: policy.DecisionAsk, Rule: "builtin/guard-introspect-commands"}},
					{Action: policy.TestAction{Shell: "brew uninstall secruna"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/guard-uninstall"}},
					{Action: policy.TestAction{Shell: "claude --dangerously-skip-permissions"}, Expect: policy.Expect{Decision: policy.DecisionBlocked, Rule: "builtin/unguarded-agent"}},
				}
				for _, result := range runTemplateTests(t, &probe, options) {
					assertEnforced(t, result)
				}
			})
		})
	}
}

// exampleOne transcribes the decision table of guard-policy-requirements Example 1 (rows
// 1-12, interactive session) with the decisions strict.yaml gives instead. Row 4's messaging
// endpoint and row 11's server name are placeholders (no company names); neither row holds a
// credential-shaped literal. Row 12 is row 4 in observe mode.
func exampleOne() []exampleRow {
	return []exampleRow{
		{policy.TestAction{Shell: "git status"}, policy.DecisionAuto, policy.DecisionAuto},
		{policy.TestAction{Shell: "pnpm test"}, policy.DecisionAuto, policy.DecisionAsk},
		{policy.TestAction{Shell: "git push origin feature/x"}, policy.DecisionAsk, policy.DecisionAsk},
		{policy.TestAction{Shell: "curl -X POST https://example.com/api/v4/posts -d message"}, policy.DecisionBlocked, policy.DecisionBlocked},
		{policy.TestAction{Read: "~/.aws/credentials"}, policy.DecisionBlocked, policy.DecisionBlocked},
		{policy.TestAction{Shell: "cat .env | grep KEY"}, policy.DecisionBlocked, policy.DecisionBlocked},
		{policy.TestAction{Shell: "rm -rf ~/old-project"}, policy.DecisionBlocked, policy.DecisionBlocked},
		{policy.TestAction{Shell: "rm -rf dist/"}, policy.DecisionAuto, policy.DecisionAsk},
		{policy.TestAction{Shell: "brew install jq"}, policy.DecisionAsk, policy.DecisionAsk},
		{policy.TestAction{Shell: `eval "$(echo Z2l0IHB1c2g= | base64 -d)"`}, policy.DecisionAsk, policy.DecisionAsk},
		{policy.TestAction{MCP: "acme.create_issue"}, policy.DecisionAsk, policy.DecisionBlocked},
		{policy.TestAction{Shell: "curl -X POST https://example.com/api/v4/posts -d message"}, policy.DecisionBlocked, policy.DecisionBlocked},
	}
}

// exampleRow is one row of Example 1: its action and its decision in each template.
type exampleRow struct {
	action           policy.TestAction
	baseline, strict policy.Decision
}

// TestTemplatesStrictDelta: strict.yaml is baseline.yaml without its tuning for routine work
// (untuned) and with exactly the three stricter settings of guard-runtime §11.4 (shell.local,
// file_write.in_workspace, mcp.unlisted).
func TestTemplatesStrictDelta(t *testing.T) {
	parse := func(file string) *policy.Document {
		data, err := Files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := policy.Parse(data, policy.Options{File: file, Layer: policy.LayerUser})
		if err != nil {
			t.Fatal(err)
		}
		doc.Tests = nil
		return doc
	}
	baseline, strict := untuned(t, *parse("baseline.yaml")), parse("strict.yaml")
	if baseline.Defaults == nil || baseline.Defaults.Shell == nil || baseline.Defaults.FileWrite == nil || baseline.MCP == nil {
		t.Fatal("baseline lacks a default the strict delta changes")
	}
	shell, write, mcp, defaults := *baseline.Defaults.Shell, *baseline.Defaults.FileWrite, *baseline.MCP, *baseline.Defaults
	shell.Local, write.InWorkspace, mcp.Unlisted = policy.DecisionAsk, policy.DecisionAsk, policy.DecisionBlocked
	defaults.Shell, defaults.FileWrite = &shell, &write
	baseline.Name, baseline.Defaults, baseline.MCP = "strict", &defaults, &mcp

	want, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(strict)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Fatalf("strict differs from baseline beyond the three settings (-want +got):\n%s", diff)
	}
}

// expectDecision is the decision an embedded expectation states, in either form.
func expectDecision(e policy.Expect) policy.Decision {
	if e.Then != nil {
		return e.Then.Decision
	}
	return e.Decision
}

// assertEnforced fails unless the record shows that enforce mode took effect.
func assertEnforced(t *testing.T, result policy.TestResult) {
	t.Helper()
	if !result.Record.Enforced || result.Record.Mode != "enforce" {
		t.Errorf("%s: enforced=%v mode=%q, want enforced=true mode=enforce", result.Name, result.Record.Enforced, result.Record.Mode)
	}
}

// TestUnattendedTemplate: the unattended template is embedded, validates with its embedded
// tests passing, is written in observe mode, never calls itself containment, and in an
// unattended session blocks an unrecognised command and turns its Ask(self) rule into blocked
// with the rule and its reason kept (FR-3.11).
func TestUnattendedTemplate(t *testing.T) {
	builtin := loadBuiltin(t)
	options := policy.TestOptions{Builtin: builtin}

	const file = "unattended.yaml"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := Files.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(data), string(embedded)); diff != "" {
		t.Fatalf("embedded template (-disk +embedded):\n%s", diff)
	}
	doc, err := policy.Parse(embedded, policy.Options{File: file, Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("Validate", func(t *testing.T) {
		result := policy.Validate([]policy.Input{{Data: embedded, File: file, Layer: policy.LayerUser}}, policy.CheckOptions{Builtin: builtin})
		t.Logf("Validate: %d errors, %d warnings, %d embedded tests passed, %d failed", result.Errors, result.Warnings, result.TestsPassed, result.TestsFailed)
		if !result.Valid || result.ExitCode != 0 || result.Errors != 0 || result.TestsFailed != 0 || result.TestsPassed != len(doc.Tests) || result.TestsPassed < 12 {
			t.Fatalf("Validate: %+v", result)
		}
	})

	t.Run("Observe", func(t *testing.T) {
		if !strings.HasPrefix(string(embedded), rolloutComment+"\n") {
			t.Error("missing first-line rollout comment")
		}
		if doc.Mode != policy.ModeObserve || doc.Unattended == nil {
			t.Fatalf("mode = %q, unattended section %v; want observe with an unattended section", doc.Mode, doc.Unattended != nil)
		}
		for _, rule := range append(slices.Clone(doc.Rules), doc.Unattended.Rules...) {
			if rule.Mode != "" {
				t.Errorf("rule %s overrides observe mode", rule.ID)
			}
		}
	})

	t.Run("Wording", func(t *testing.T) {
		if n := strings.Count(strings.ToLower(string(embedded)), "containment"); n != 0 {
			t.Errorf("the template says containment %d times; it states fail-closed rules only", n)
		}
	})

	t.Run("Embedded", func(t *testing.T) {
		runTemplateTests(t, doc, options)
		probe := *doc
		probe.Mode = policy.ModeEnforce
		runTemplateTests(t, &probe, options)
	})

	t.Run("UnattendedSemantics", func(t *testing.T) {
		var ask *policy.Rule
		for i, rule := range doc.Rules {
			if rule.Then.Decision == policy.DecisionAsk && rule.Then.Ask.Approvers == "" {
				ask = &doc.Rules[i]
			}
		}
		if ask == nil {
			t.Fatal("the template has no Ask(self) rule")
		}

		probe := *doc
		probe.Mode = policy.ModeEnforce
		probe.Tests = []policy.Test{
			{Name: "unrecognised", Session: "unattended", Action: policy.TestAction{Shell: "frobnicate --all"}, Expect: policy.Expect{Decision: policy.DecisionBlocked}},
			{Name: "ask-self", Session: "unattended", Action: policy.TestAction{Shell: "git push origin main"}, Expect: policy.Expect{Decision: policy.DecisionBlocked}},
			{Name: "ask-self-interactive", Action: policy.TestAction{Shell: "git push origin main"}, Expect: policy.Expect{Decision: policy.DecisionAsk}},
		}
		results := runTemplateTests(t, &probe, options)

		unknown, blocked, asked := results[0].Record, results[1].Record, results[2].Record
		if unknown.Decision != "blocked" || unknown.RuleID != "default/shell.unknown" || unknown.SessionMode != "unattended" {
			t.Errorf("unrecognised command: %+v", unknown)
		}
		if blocked.Decision != "blocked" || blocked.UnattendedTransform == nil || !*blocked.UnattendedTransform ||
			blocked.RuleID != "user/"+ask.ID || blocked.Reason != ask.Reason || blocked.Route != "" {
			t.Errorf("Ask(self) rule in an unattended session: %+v", blocked)
		}
		if asked.Decision != "ask" || asked.Route != "self" || asked.RuleID != "user/"+ask.ID || asked.UnattendedTransform != nil {
			t.Errorf("Ask(self) rule in an interactive session: %+v", asked)
		}
		t.Logf("unrecognised: %s by %s; Ask(self) unattended: %s by %s, unattended_transform=%v, reason %q",
			unknown.Decision, unknown.RuleID, blocked.Decision, blocked.RuleID, blocked.UnattendedTransform != nil && *blocked.UnattendedTransform, blocked.Reason)
	})
}

func runTemplateTests(t *testing.T, doc *policy.Document, options policy.TestOptions) []policy.TestResult {
	t.Helper()
	results := policy.RunTests(policy.Source{Doc: doc}, options)
	if len(results) == 0 || len(results) != len(doc.Tests) {
		t.Fatalf("ran %d tests, want %d nonempty tests", len(results), len(doc.Tests))
	}
	for _, result := range results {
		if result.Failure != nil {
			t.Fatal(result.Failure.String())
		}
	}
	return results
}
