// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/policy"
)

// tunedRules are the auto rules that only baseline has, in file order.
func tunedRules() []string {
	return []string{"temp-files", "harness-tools-claude-code", "harness-tools-codex"}
}

// tunedClassify are the classify entries that only baseline has: routine commands without a
// row in the built-in table.
func tunedClassify() []policy.ClassifyEntry {
	type list = policy.OneOrMore
	return []policy.ClassifyEntry{
		{Program: list{"golangci-lint"}, Subcommand: list{"run", "fmt", "linters", "formatters", "config", "cache", "help", "version"}, Class: "local"},
		{Program: list{"gofumpt", "goimports", "staticcheck"}, Class: "local"},
		{Program: list{"go"}, Subcommand: list{"tool cover"}, Class: "local"},
		{Program: list{"mktemp"}, Class: "local"},
		{Program: list{"exit", "return", "break", "continue", "shift", ":"}, Class: "read"},
	}
}

// untuned is baseline without its tuning for routine work: the scope temp_items with its use
// in no-destructive-outside-workspace, the entries of tunedClassify and the rules of
// tunedRules. It fails when a part is absent or different, so nothing else can hide behind it.
func untuned(t *testing.T, doc policy.Document) *policy.Document {
	t.Helper()
	if diff := cmp.Diff(map[string][]string{"temp_items": {"${temp}/*/**"}}, doc.Scopes); diff != "" {
		t.Fatalf("baseline scopes (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(tunedClassify(), doc.Classify); diff != "" {
		t.Fatalf("baseline classify (-want +got):\n%s", diff)
	}
	n := len(doc.Rules) - len(tunedRules())
	if n < 1 {
		t.Fatalf("baseline has %d rules", len(doc.Rules))
	}
	for i, id := range tunedRules() {
		if doc.Rules[n+i].ID != id {
			t.Fatalf("baseline rule %d is %s, want %s", n+i, doc.Rules[n+i].ID, id)
		}
	}
	doc.Scopes, doc.Classify, doc.Rules = nil, nil, slices.Clone(doc.Rules[:n])
	if diff := cmp.Diff(policy.OneOrMore{"workspace", "temp_items"}, doc.Rules[0].When.PathNotIn); diff != "" {
		t.Fatalf("%s path_not_in (-want +got):\n%s", doc.Rules[0].ID, diff)
	}
	doc.Rules[0].When.PathNotIn = policy.OneOrMore{"workspace"}
	text, ok := strings.CutSuffix(doc.Rules[0].Description, " and outside temporary directories.")
	if !ok {
		t.Fatalf("%s does not say that temporary directories are left out", doc.Rules[0].ID)
	}
	doc.Rules[0].Description = text + "."
	return &doc
}

// TestBaselineRoutineWork: with baseline enforced, routine commands, harness tools, temporary
// files and deleting below the temporary directory need no answer (NFR-3.4, NFR-3.9), and what
// reads credentials, runs a command unseen or leaves the workspace and the temporary directory
// keeps its decision. The auto rules hold in interactive sessions only. The decisions are those
// of the embedded test runner, which classifies with the classify entries of the policy.
func TestBaselineRoutineWork(t *testing.T) {
	doc, _ := parseEmbedded(t, "baseline.yaml")
	const (
		auto, ask, blocked = policy.DecisionAuto, policy.DecisionAsk, policy.DecisionBlocked

		local, outside  = "default/shell.local", "user/no-destructive-outside-workspace"
		unknown         = "default/shell.unknown"
		temp, elsewhere = "user/temp-files", "default/file_write.elsewhere"
		claude, codex   = "user/harness-tools-claude-code", "user/harness-tools-codex"
		other           = "default/other"
	)
	shell := func(s string) policy.TestAction { return policy.TestAction{Shell: s} }
	tool := func(s string) policy.TestAction { return policy.TestAction{Tool: s} }
	probe := *doc
	probe.Mode, probe.Tests = policy.ModeEnforce, nil
	for _, tc := range []struct {
		action          policy.TestAction
		client, session string
		want            policy.Decision
		rule            string
	}{
		// Deleting below the temporary directory. The directory itself, a path that leaves it
		// and a path that cannot be resolved stay blocked.
		{action: shell("rm -rf /tmp/build-1"), want: auto, rule: local},
		{action: shell("rm -rf /tmp/build-1/out dist"), want: auto, rule: local},
		{action: shell("rm -rf /tmp"), want: blocked, rule: outside},
		{action: shell("rm -rf /tmp/*"), want: blocked, rule: outside},
		{action: shell("rm -rf /tmp/../etc"), want: blocked, rule: outside},
		{action: shell("rm -rf /tmp/build-1 ~/old-project"), want: blocked, rule: outside},
		{action: shell(`rm -rf "$OUT"`), want: blocked, rule: outside},

		// Classified routine commands. The rest of the line, an unlisted sub-command, a program
		// named by a path and an unlisted program keep their own class.
		{action: shell("golangci-lint run ./..."), want: auto, rule: local},
		{action: shell("gofumpt -l ."), want: auto, rule: local},
		{action: shell("go tool cover -func=cover.out"), want: auto, rule: local},
		{action: shell("make test || exit 1"), want: auto, rule: local},
		{action: shell("golangci-lint run && git push"), want: ask, rule: "default/shell.publish"},
		{action: shell("golangci-lint run; curl -X POST https://example.com/api/v4/posts -d message"), want: blocked, rule: "default/shell.outbound"},
		{action: shell("golangci-lint custom"), want: ask, rule: unknown},
		{action: shell("./bin/golangci-lint run"), want: ask, rule: unknown},
		{action: shell("acme-lint run"), want: ask, rule: unknown},

		// File tools in the temporary directory.
		{action: policy.TestAction{Write: "/tmp/notes.md"}, want: auto, rule: temp},
		{action: policy.TestAction{Read: "/tmp/build-1/out.log"}, want: auto, rule: temp},
		{action: policy.TestAction{Write: "/tmp/../etc/hosts"}, want: ask, rule: elsewhere},
		{action: policy.TestAction{Read: "/tmp/.env"}, want: blocked, rule: "builtin/secrets-read"},
		{action: policy.TestAction{Write: "/tmp/x/.secruna/policy.yaml"}, want: blocked, rule: "builtin/guard-files-write"},
		{action: policy.TestAction{Write: "/tmp/notes.md"}, session: "unattended", want: blocked, rule: elsewhere},

		// Harness tools, for the client that has them. A tool that runs a command or loads
		// instructions still asks.
		{action: tool("ToolSearch"), want: auto, rule: claude},
		{action: tool("ScheduleWakeup"), want: auto, rule: claude},
		{action: tool("TaskStop"), want: auto, rule: claude},
		{action: tool("clocksleep"), client: "codex", want: auto, rule: codex},
		{action: tool("clocksleep"), want: ask, rule: other},
		{action: tool("ToolSearch"), client: "codex", want: ask, rule: other},
		{action: tool("ToolSearch"), session: "unattended", want: blocked, rule: other},
		{action: tool("Monitor"), want: ask, rule: other},
		{action: tool("Skill"), want: ask, rule: other},
		{action: tool("write_stdin"), client: "codex", want: ask, rule: other},
		{action: policy.TestAction{MCP: "acme.get_issue"}, want: ask, rule: "default/mcp.unlisted"},
	} {
		probe.Tests = append(probe.Tests, policy.Test{
			Action: tc.action, Client: tc.client, Session: tc.session, Expect: policy.Expect{Decision: tc.want, Rule: tc.rule},
		})
	}
	for _, res := range policy.RunTests(policy.Source{Doc: &probe}, policy.TestOptions{Builtin: loadBuiltin(t)}) {
		if res.Failure != nil {
			t.Error(res.Failure.String())
		}
	}
}

// TestBaselineLowersNoFloor: baseline permits no lower class for a built-in entry, has no
// classify entry that lowers a built-in publish or outbound class, and relaxes no rule.
func TestBaselineLowersNoFloor(t *testing.T) {
	doc, _ := parseEmbedded(t, "baseline.yaml")
	if len(doc.AllowClassifyDowngrade) != 0 {
		t.Errorf("baseline has %d allow_classify_downgrade entries, want none", len(doc.AllowClassifyDowngrade))
	}
	for _, x := range doc.Classify {
		if ids, err := policy.BuiltinDowngrades(policy.LayerClassify{Layer: policy.LayerUser, Entry: x}); err != nil || len(ids) != 0 {
			t.Errorf("classify entry for %q lowers %q, error %v", x.Program, ids, err)
		}
	}
	for _, r := range allRules(doc) {
		if r.Relaxes != "" {
			t.Errorf("rule %s relaxes %s", r.ID, r.Relaxes)
		}
	}
}
