// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// tunedRules are the rules that only baseline has, in file order: the block on a temporary
// directory itself, the limit of the classified tools, then the auto rules.
func tunedRules() []string {
	return []string{"no-destructive-temp-directory", "routine-tools-outside-repository", "temp-files", "harness-tools-claude-code", "harness-tools-codex"}
}

// tunedClassify are the classify entries that only baseline has: routine commands without a
// row in the built-in table, after the forms of them that stay unknown.
func tunedClassify() []policy.ClassifyEntry {
	type list = policy.OneOrMore
	return []policy.ClassifyEntry{
		{
			Program:   list{"golangci-lint", "gofumpt", "goimports", "staticcheck", "mktemp", ":"},
			ArgsMatch: []string{"-*=/*", "-*=~*", "-*..*", "-p/*", "*$*", "*`*"}, Class: "unknown",
		},
		{
			Program: list{"go"}, Subcommand: list{"tool cover"},
			ArgsMatch: []string{"/*", "~*", "-o=/*", "-o=~*", "--o=/*", "--o=~*", "*..*", "*$*", "*`*"}, Class: "unknown",
		},
		{Program: list{"golangci-lint"}, Subcommand: list{"run", "fmt", "linters", "formatters", "config", "cache", "help", "version"}, Class: "local"},
		{Program: list{"gofumpt", "goimports", "staticcheck"}, Class: "local"},
		{Program: list{"go"}, Subcommand: list{"tool cover"}, Class: "local"},
		{Program: list{"mktemp"}, Class: "local"},
		{Program: list{"exit", "return", "break", "continue", ":"}, Class: "read"},
	}
}

// untuned is baseline without its tuning for routine work: the scope temp in
// no-destructive-outside-workspace, the entries of tunedClassify and the rules of tunedRules.
// It fails when a part is absent or different, so nothing else can hide behind it, and when
// baseline defines a scope: baseline in two layers would then be refused.
func untuned(t *testing.T, doc policy.Document) *policy.Document {
	t.Helper()
	if len(doc.Scopes) != 0 {
		t.Fatalf("baseline defines the scopes %v, want none", doc.Scopes)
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
	doc.Classify, doc.Rules = nil, slices.Clone(doc.Rules[:n])
	if diff := cmp.Diff(policy.OneOrMore{"workspace", "temp"}, doc.Rules[0].When.PathNotIn); diff != "" {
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
		tempDir         = "user/no-destructive-temp-directory"
		unknown         = "default/shell.unknown"
		tools           = "user/routine-tools-outside-repository"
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
		{action: shell("rm -rf /tmp"), want: blocked, rule: tempDir},
		{action: shell("rm -rf /tmp/"), want: blocked, rule: tempDir},
		{action: shell("rm -rf /tmp/build-1 /tmp"), want: blocked, rule: tempDir},
		{action: shell("rm -rf /tmp/build-1/.."), want: blocked, rule: tempDir},
		{action: shell("cd /tmp && rm -rf ."), want: blocked, rule: tempDir},
		{action: shell("rm -rf /var/tmp"), want: blocked, rule: tempDir},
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

		// A classified tool that can write asks before it touches a path outside the repository
		// and the temporary directory, in an operand, in the word of an option or known only at
		// run time, and an unattended session blocks it.
		{action: shell("gofumpt -w /work/repo/x.go"), want: auto, rule: local},
		{action: shell("gofumpt -w ~/other/x.go"), want: ask, rule: tools},
		{action: shell("gofumpt -w ~/other/x.go"), session: "unattended", want: blocked, rule: tools},
		{action: shell("gofumpt -w x.go ../other/y.go"), want: ask, rule: tools},
		{action: shell("cd ~/other && gofumpt -w ."), want: ask, rule: tools},
		{action: shell("gofumpt -w $FILES"), want: ask, rule: unknown},
		{action: shell("gofumpt -w x.go; rm -rf ~/old-project"), want: blocked, rule: outside},
		{action: shell("goimports -w /etc/x.go"), want: ask, rule: tools},
		{action: shell("goimports -w ~/.zshrc"), want: ask, rule: tools},
		{action: shell("staticcheck ~/other/..."), want: ask, rule: tools},
		{action: shell("golangci-lint fmt ~/other/x.go"), want: ask, rule: tools},
		{action: shell("golangci-lint run --output.json.path ~/x.json"), want: ask, rule: tools},
		{action: shell("golangci-lint run --output.json.path=/etc/x.json"), want: ask, rule: unknown},
		{action: shell("golangci-lint run --output.json.path=../x.json"), want: ask, rule: unknown},
		{action: shell("golangci-lint run --new-from-rev=origin/main ./... 2>&1 | tail -5"), want: auto, rule: local},
		{action: shell("golangci-lint run ./... > /tmp/lint.log 2>/dev/null"), want: auto, rule: local},
		{action: shell("mktemp -d"), want: auto, rule: local},
		{action: shell("mktemp -d /tmp/x.XXXX"), want: auto, rule: local},
		{action: shell("mktemp ~/other/x.XXXX"), want: ask, rule: tools},
		{action: shell("mktemp -p /etc"), want: ask, rule: tools},
		{action: shell("mktemp -p/etc"), want: ask, rule: unknown},
		{action: shell("mktemp --tmpdir=/etc"), want: ask, rule: unknown},
		{action: shell("go tool cover -html=/tmp/c.out -o cover.html"), want: auto, rule: local},
		{action: shell("go tool cover -html=c.out -o ~/other/x.html"), want: ask, rule: unknown},
		{action: shell("go tool cover -html=c.out -o ~/other/x.html"), session: "unattended", want: blocked, rule: unknown},
		{action: shell("go tool cover -html=c.out -o=/etc/x.html"), want: ask, rule: unknown},
		{action: shell("go tool cover -html=c.out -o ../x.html"), want: ask, rule: unknown},

		// What changes a variable or the positional parameters for the rest of the line.
		{action: shell("while :; do break; done"), want: auto, rule: "default/shell.read"},
		{action: shell(`: "${DIR:=value}"`), want: ask, rule: unknown},
		{action: shell("shift"), want: ask, rule: unknown},
		{action: shell("read DIR"), want: ask, rule: unknown},
		{action: shell("unset DIR"), want: ask, rule: unknown},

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

// TestBaselineBelowAnotherPolicy: the embedded tests of baseline pass as a user policy below an
// organisation, a system or a trusted repository policy, as guard doctor and guard validate
// --layers run them. The user layer is then not the top layer, so its rules cannot loosen a
// default: temporary files and harness tools ask, and what classify lets through does not.
func TestBaselineBelowAnotherPolicy(t *testing.T) {
	doc, raw := parseEmbedded(t, "baseline.yaml")
	upper := []byte("version: 1\nname: acme\nrules:\n  - {id: no-terraform, when: {kind: shell, program: [terraform]}, then: blocked, reason: No terraform here.}\n")
	for _, layer := range []policy.Layer{policy.LayerOrg, policy.LayerSystem, policy.LayerRepo} {
		t.Run(string(layer), func(t *testing.T) {
			res := policy.Validate([]policy.Input{
				{Data: upper, File: "upper.yaml", Layer: layer},
				{Data: raw, File: "baseline.yaml", Layer: policy.LayerUser},
			}, policy.CheckOptions{Builtin: loadBuiltin(t), Merge: policy.MergeOptions{RepoTrusted: true}})
			if !res.Valid || res.TestsPassed != len(doc.Tests) {
				t.Errorf("valid %v, %d of %d tests passed: %v", res.Valid, res.TestsPassed, len(doc.Tests), res.Diagnostics)
			}

			upperDoc, err := policy.Parse(upper, policy.Options{File: "upper.yaml", Layer: layer})
			if err != nil {
				t.Fatal(err)
			}
			probe := *doc
			probe.Tests = []policy.Test{
				{Action: policy.TestAction{Write: "/tmp/notes.md"}, Expect: policy.Expect{Decision: policy.DecisionAsk, Rule: "default/file_write.elsewhere"}},
				{Action: policy.TestAction{Tool: "ToolSearch"}, Expect: policy.Expect{Decision: policy.DecisionAsk, Rule: "default/other"}},
				{Action: policy.TestAction{Shell: "golangci-lint run ./..."}, Expect: policy.Expect{Decision: policy.DecisionAuto, Rule: "default/shell.local"}},
			}
			for _, r := range policy.RunTests(policy.Source{Doc: &probe}, policy.TestOptions{Builtin: loadBuiltin(t), Base: []policy.Source{{Doc: upperDoc}}}) {
				if r.Failure != nil {
					t.Error(r.Failure.String())
				}
			}
		})
	}
}

// TestBaselineInTwoLayers: baseline is valid, with all of its embedded tests passing, as the user
// policy below an organisation, a system or a trusted repository policy that is baseline too, as
// guard init --scope project makes it. A name that both layers define would be refused.
func TestBaselineInTwoLayers(t *testing.T) {
	doc, raw := parseEmbedded(t, "baseline.yaml")
	for _, layer := range []policy.Layer{policy.LayerOrg, policy.LayerSystem, policy.LayerRepo} {
		t.Run(string(layer), func(t *testing.T) {
			res := policy.Validate([]policy.Input{
				{Data: raw, File: "upper.yaml", Layer: layer},
				{Data: raw, File: "baseline.yaml", Layer: policy.LayerUser},
			}, policy.CheckOptions{Builtin: loadBuiltin(t), Merge: policy.MergeOptions{RepoTrusted: true}})
			if !res.Valid || res.TestsPassed != 2*len(doc.Tests) {
				t.Errorf("valid %v, %d of %d tests passed: %v", res.Valid, res.TestsPassed, 2*len(doc.Tests), res.Diagnostics)
			}
		})
	}
}

// TestBaselineTempFilesEveryPath: temp-files decides on a file tool call with several paths
// only when every path is in the temporary directory; one path outside it, or one that cannot
// be resolved, keeps the decision of the defaults.
func TestBaselineTempFilesEveryPath(t *testing.T) {
	doc, _ := parseEmbedded(t, "baseline.yaml")
	probe := *doc
	probe.Mode = policy.ModeEnforce
	paths, roots := action.PathContext{OS: "linux", Home: "/home/dev"}, []string{"/work/repo"}
	scopes, err := action.NewScopes(paths, roots, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewPolicy(policy.Merge([]policy.Source{{Doc: &probe}}, policy.MergeOptions{}), policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: roots})
	if err != nil {
		t.Fatal(err)
	}
	const temp = "user/temp-files"
	for _, kind := range []string{"file_read", "file_write"} {
		elsewhere := "default/" + kind + ".elsewhere"
		for _, tc := range []struct {
			name       string
			paths      []string
			unresolved bool
			decision   policy.Decision
			rule       string
		}{
			{"every path in the temporary directory", []string{"/tmp/a", "/tmp/b/c"}, false, policy.DecisionAuto, temp},
			{"a home file second", []string{"/tmp/a", "/home/dev/.zshrc"}, false, policy.DecisionAsk, elsewhere},
			{"a home file first", []string{"/home/dev/.zshrc", "/tmp/a"}, false, policy.DecisionAsk, elsewhere},
			{"an unresolved path", []string{"/tmp/a"}, true, policy.DecisionAsk, elsewhere},
		} {
			a := &action.Action{Kind: kind, Client: "claude-code", PathsUnresolved: tc.unresolved}
			a.Session.Mode = "interactive"
			for _, path := range tc.paths {
				a.Paths = append(a.Paths, schema.PathRef{Path: path, Op: strings.TrimPrefix(kind, "file_"), Source: "arg"})
			}
			got := policy.Evaluate(policy.Subject{Action: a, Now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}, p)
			if got.Decision != string(tc.decision) || got.RuleID != tc.rule {
				t.Errorf("%s, %s: %s by %s, want %s by %s", kind, tc.name, got.Decision, got.RuleID, tc.decision, tc.rule)
			}
		}
	}
}

// TestBaselineShellTestsOnDevice: the shell commands of the embedded tests of baseline, and routine
// commands on temporary files, get the expected decision in the classification that the hook uses
// too, not only in the embedded test runner.
func TestBaselineShellTestsOnDevice(t *testing.T) {
	doc, _ := parseEmbedded(t, "baseline.yaml")
	probe := *doc
	probe.Mode = policy.ModeEnforce
	device := "linux"
	if runtime.GOOS == "darwin" {
		device = "darwin" // /tmp is a link there, and the scope temp holds its target
	}
	const work = "/nonexistent/repo"
	paths, roots := action.PathContext{OS: device, Home: "/nonexistent/home", Cwd: work}, []string{work}
	scopes, err := action.NewScopes(paths, roots, nil)
	if err != nil {
		t.Fatal(err)
	}
	merged := policy.Merge([]policy.Source{{Doc: loadBuiltin(t)}, {Doc: &probe}}, policy.MergeOptions{})
	p, err := policy.NewPolicy(merged, policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: roots})
	if err != nil {
		t.Fatal(err)
	}
	table, err := merged.ClassifyTable()
	if err != nil {
		t.Fatal(err)
	}
	const auto, ask, blocked = policy.DecisionAuto, policy.DecisionAsk, policy.DecisionBlocked
	tests := []policy.Test{
		{Action: policy.TestAction{Shell: "go test ./... > /tmp/out.log 2>&1; tail -5 /tmp/out.log"}, Expect: policy.Expect{Decision: auto}},
		{Action: policy.TestAction{Shell: "grep -n FAIL /tmp/out.log | head"}, Expect: policy.Expect{Decision: auto}},
		{Action: policy.TestAction{Shell: "cd /tmp && rm -rf ."}, Expect: policy.Expect{Decision: blocked}},
		{Action: policy.TestAction{Shell: "grep -n FAIL /tmp/out.log && git push"}, Expect: policy.Expect{Decision: ask}},
		{Action: policy.TestAction{Shell: "cat /tmp/.env"}, Expect: policy.Expect{Decision: blocked}},
		{Action: policy.TestAction{Shell: "cat ~/notes/todo.txt"}, Expect: policy.Expect{Decision: ask}},
	}
	embedded := 0
	for _, x := range doc.Tests {
		if x.Action.Shell != "" && x.Session == "" {
			tests = append(tests, x)
			embedded++
		}
	}
	if embedded < 20 {
		t.Errorf("%d embedded tests of shell commands, want at least 20", embedded)
	}
	for _, x := range tests {
		a := &action.Action{Kind: "shell", Client: "claude-code", CWD: work, WorkspaceRoots: roots, Shell: &schema.ActionShell{Command: x.Action.Shell, Dialect: "posix"}}
		a.Session.Mode = "interactive"
		s := policy.ClassifyAction(a, paths, scopes, table, policy.ClassifyScope{})
		s.Now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		want := x.Expect.Decision
		if x.Expect.Then != nil { // the short form, expect: auto
			want = x.Expect.Then.Decision
		}
		if got := policy.Evaluate(s, p); got.Decision != string(want) || x.Expect.Rule != "" && got.RuleID != x.Expect.Rule {
			t.Errorf("%s: %s by %s, want %s %s", x.Action.Shell, got.Decision, got.RuleID, want, x.Expect.Rule)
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
