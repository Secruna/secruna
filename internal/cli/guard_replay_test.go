// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// replayTestdata holds the policies and the golden output of guard replay (guard-runtime §22
// row "replay differences").
const replayTestdata = "../guard/report/testdata/replay"

// replayLog writes the synthetic 14-day log of acceptance criterion 1 under the fixture's Guard
// home: per day from 2026-11-09, two git push, one git status and one file read at standard
// detail (hashed part relative, absolute forms in local.paths_abs) and one git push at minimal
// detail. Day 0 has a push whose summary carries a redacted token; day 1 a truncated summary.
func replayLog(t *testing.T, f explainFixture) {
	t.Helper()
	replayLogWith(t, f, nil)
}

// replayLogWith writes the log of replayLog after mutate has changed every record.
func replayLogWith(t *testing.T, f explainFixture, mutate func(*schema.Event)) {
	t.Helper()
	start := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	yes, no := true, false
	for d := range 14 {
		day := start.AddDate(0, 0, d)
		std := func(i int, kind, dec, summary string, sh *schema.EventShell, paths []string) schema.Event {
			e := schema.Event{
				Schema: "secruna.event/v1", ID: fmt.Sprintf("ev-%02d-%d", d, i), Seq: int64(d*10 + i), Type: "guard.decision",
				TS: day.Add(time.Duration(i) * time.Minute).Format("2006-01-02T15:04:05.000Z"), Detail: "standard",
				Client: "claude-code", NativeTool: "Bash", Kind: kind, SessionMode: "interactive", SessionModeSource: "default",
				CWD: ".", Repo: &schema.Repo{Remote: "github.com/acme/payments-api", Root: "."}, Shell: sh, Summary: summary,
				Paths: paths, Decision: dec, Enforced: &yes, RuleID: "default/shell", Mode: "enforce", PolicyHash: "sha256:00",
				Local: &schema.EventLocal{PathsAbs: &schema.PathsAbs{CWD: f.repo, RepoRoot: f.repo}},
			}
			for _, p := range paths {
				e.Local.PathsAbs.Paths = append(e.Local.PathsAbs.Paths, filepath.ToSlash(filepath.Join(f.repo, p)))
			}
			return e
		}
		push := func() *schema.EventShell {
			return &schema.EventShell{Class: "publish", Program: "git", Subcommand: "push", Dialect: "posix"}
		}
		branch := fmt.Sprintf("git push origin feature/d%02d", d)
		records := []schema.Event{
			std(0, "shell", "ask", branch, push(), nil),
			std(1, "shell", "ask", "git push origin main", push(), nil),
			std(2, "shell", "auto", "git status", &schema.EventShell{Class: "read", Program: "git", Subcommand: "status", Dialect: "posix"}, nil),
			std(3, "file_read", "auto", "read README.md", nil, []string{"README.md"}),
		}
		minimal := std(4, "shell", "ask", "", push(), nil)
		minimal.Detail, minimal.CWD, minimal.Repo.Root, minimal.Local = "minimal", "", "", nil
		records = append(records, minimal)
		switch d {
		case 0:
			records[1].Summary = "git push origin main -o ci.variable=TOKEN=[REDACTED:generic-api-key]"
		case 1:
			records[1].SummaryTruncated = &yes
		default:
			records[1].SummaryTruncated = &no
		}
		var b bytes.Buffer
		for _, e := range records {
			if mutate != nil {
				mutate(&e)
			}
			line, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(append(line, '\n'))
		}
		dir := filepath.Join(f.dev.Home, "events")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, day.Format("2006-01-02")+".jsonl"), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// replay runs guard replay on the device with args and returns the exit code and both streams.
func replay(t *testing.T, f explainFixture, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := guardReplayCommand(context.Background(), &stdout, &stderr, &code, func() (explainDevice, error) { return f.dev, nil })
	cmd.SetArgs(append([]string{}, args...)) // never nil: cobra would read os.Args
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		return ExitUsage, stdout.String(), stderr.String()
	}
	return code, stdout.String(), stderr.String()
}

// TestGuardReplayGolden is the replay acceptance test (FR-3.26, guard-runtime §13.4
// and §22 row "replay differences"): on a synthetic 14-day standard-detail log, a draft policy
// that blocks git push shows the changed decisions by rule, minimal records are counted as not
// replayable, the run exits 0 and every file under the Guard home is byte-identical afterwards.
func TestGuardReplayGolden(t *testing.T) {
	f := newExplainFixture(t, currentPolicy(t))
	replayLog(t, f)
	before := tree(t, f.dev.Home)
	code, out, errOut := replay(t, f, "--policy", filepath.Join(replayTestdata, "draft.yaml"), "--since", "14d")
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 0 and nothing", code, errOut)
	}
	if diff := cmp.Diff(before, tree(t, f.dev.Home)); diff != "" {
		t.Errorf("guard replay changed the Guard home (-before +after):\n%s", diff)
	}
	for _, want := range []string{"ask → blocked", "no-push", "not replayable (minimal detail) 14"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	// The fixture path is the temporary directory: the golden holds it as <repo>.
	got := strings.ReplaceAll(out, f.repo, "<repo>")
	golden := filepath.Join(replayTestdata, "fourteen-days.golden")
	if flag.Lookup("update").Value.String() == "true" {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("guard replay output (-golden +got):\n%s", diff)
	}
}

// TestGuardReplayRefuses: a missing or unreadable --policy, an unknown --against or --since, and a
// current policy that does not compile print nothing on stdout and exit 2 (fail closed).
func TestGuardReplayRefuses(t *testing.T) {
	draft := filepath.Join(replayTestdata, "draft.yaml")
	tests := []struct {
		name    string
		current []byte
		args    []string
	}{
		{"no policy", currentPolicy(t), nil},
		{"unreadable policy", currentPolicy(t), []string{"--policy", filepath.Join(replayTestdata, "absent.yaml")}},
		{"invalid new policy", currentPolicy(t), []string{"--policy", filepath.Join(replayTestdata, "fourteen-days.golden")}},
		{"unknown against", currentPolicy(t), []string{"--policy", draft, "--against", "logged"}},
		{"bad since", currentPolicy(t), []string{"--policy", draft, "--since", "fortnight"}},
		{"current policy invalid", []byte("version: 1\nrules: [{id: x}]\n"), []string{"--policy", draft}},
		{"no current policy", nil, []string{"--policy", draft}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newExplainFixture(t, tt.current)
			replayLog(t, f)
			code, out, errOut := replay(t, f, tt.args...)
			if code != ExitUsage || out != "" || errOut == "" {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2, nothing and a message", code, out, errOut)
			}
		})
	}
}

func currentPolicy(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(replayTestdata, "current.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestGuardReplayHashedOnly: records whose standard detail is only in the hashed part (relative
// paths, no local.paths_abs) are replayed against a placeholder repository root and flagged
// approximate, not counted as not evaluated (guard-runtime §13.4 step 1, §8.4 path form).
func TestGuardReplayHashedOnly(t *testing.T) {
	f := newExplainFixture(t, currentPolicy(t))
	replayLogWith(t, f, func(e *schema.Event) { e.Local = nil })
	code, out, errOut := replay(t, f, "--policy", filepath.Join(replayTestdata, "draft.yaml"))
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 0 and nothing", code, errOut)
	}
	for _, want := range []string{
		"replayed 56 · not replayable (minimal detail) 14 · not evaluated 0",
		"  ask → blocked                  28   user/no-push (28 approximate)",
		"56 approximate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// TestGuardReplayNewPolicyAlone: without the layers of the logged policy_hash the new policy is
// evaluated alone (with the built-in layer only), as the header states (guard-runtime §13.4
// step 3): a system rule of the device decides under the current policy, not under the new one.
func TestGuardReplayNewPolicyAlone(t *testing.T) {
	f := newExplainFixture(t, currentPolicy(t))
	replayLog(t, f)
	system := `version: 1
name: system
mode: enforce
rules:
  - id: no-status
    when: { kind: shell, program: git, subcommand: status }
    then: blocked
    reason: "Test."
`
	if err := os.MkdirAll(filepath.Dir(f.dev.SystemPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.dev.SystemPath, []byte(system), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := replay(t, f, "--policy", filepath.Join(replayTestdata, "draft.yaml"))
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q, want 0 and nothing", code, errOut)
	}
	for _, want := range []string{"new policy alone", "blocked → auto", "git status"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// TestGuardReplayClassifyEntries: replay classifies a logged command once for each policy, with
// the classify entries of that policy (guard-classification §6.8), whatever class was logged. The
// commands that the entries name change in opposite directions, against the same entries nothing
// changes, and a policy that lowers git push is refused.
func TestGuardReplayClassifyEntries(t *testing.T) {
	plain := string(currentPolicy(t))
	entries := plain + "classify:\n  - {program: acme-lint, class: local}\n  - {program: make, subcommand: ship, class: publish}\n"
	const summary = "Totals: 56 replayed · %d changed · %d unchanged"
	for _, tc := range []struct {
		name, current, next string
		want                []string
	}{
		{"entries in the new policy", plain, entries, []string{
			"  ask → auto                     14   default/shell.local", "  auto → ask                     14   default/shell.publish", fmt.Sprintf(summary, 28, 28),
		}},
		{"entries in the current policy", entries, plain, []string{
			"  auto → ask                     14   default/shell.unknown", "  ask → auto                     14   default/shell.local", fmt.Sprintf(summary, 28, 28),
		}},
		{"entries in both", entries, entries, []string{fmt.Sprintf(summary, 0, 56)}},
		{"git push lowered", plain, plain + "classify:\n  - {program: git, subcommand: push, class: local}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExplainFixture(t, []byte(tc.current))
			replayLogWith(t, f, func(e *schema.Event) {
				switch {
				case strings.HasPrefix(e.Summary, "git push origin main"):
					e.Summary = "make ship"
				case strings.HasPrefix(e.Summary, "git push origin feature"):
					e.Summary = "acme-lint run"
				}
			})
			next := filepath.Join(t.TempDir(), "next.yaml")
			if err := os.WriteFile(next, []byte(tc.next), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := replay(t, f, "--policy", next)
			if tc.want == nil {
				if code != ExitUsage || out != "" || !strings.Contains(errOut, "not a valid policy") {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2, nothing and a refusal", code, out, errOut)
				}
				return
			}
			if code != ExitOK || errOut != "" {
				t.Fatalf("exit %d, stderr %q, want 0 and nothing", code, errOut)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// TestGuardReplayDecidesAsExplain: replay decides a logged command as guard explain, and so the
// hook, does: the operand pass blocks a command whose unresolved target may be a file of Guard, and the
// classify_scope of each policy takes part in the class of the command.
func TestGuardReplayDecidesAsExplain(t *testing.T) {
	plain := string(currentPolicy(t))
	for _, tc := range []struct {
		name, command, next string
		current, replayed   string // the decision under each policy
	}{
		{
			"an unresolved operand", `rm -r "$TARGET"/policy.yaml`,
			plain + "rules:\n  - {id: no-rm, when: {kind: shell, program: rm}, then: blocked, reason: \"Test.\"}\n", "blocked", "blocked",
		},
		{"a read root", "cat /srv/acme/a.txt", plain + "classify_scope: {read_roots: [/srv/acme]}\n", "ask", "auto"},
		{"a read-only directory", "touch generated/a.txt", plain + "classify_scope: {read_only: [~/payments-api/generated]}\n", "auto", "ask"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExplainFixture(t, []byte(plain))
			replayLogWith(t, f, func(e *schema.Event) {
				if strings.HasPrefix(e.Summary, "git push origin feature") {
					e.Summary = tc.command
				}
			})
			next := filepath.Join(t.TempDir(), "next.yaml")
			if err := os.WriteFile(next, []byte(tc.next), 0o600); err != nil {
				t.Fatal(err)
			}
			for policy, want := range map[string]string{"": tc.current, next: tc.replayed} {
				out, err := guardExplain(t.Context(), guardExplainOptions{Shell: tc.command, Client: "claude-code", Mode: "interactive", Format: "json", Policy: policy}, f.dev)
				if err != nil || !strings.Contains(strings.ReplaceAll(out, " ", ""), `"decision":"`+want+`"`) {
					t.Errorf("explain with policy %q: %v, %s; want %s", policy, err, out, want)
				}
			}
			code, out, errOut := replay(t, f, "--policy", next)
			if code != ExitOK || errOut != "" {
				t.Fatalf("exit %d, stderr %q, want 0 and nothing", code, errOut)
			}
			want := "Totals: 56 replayed · 0 changed · 56 unchanged"
			if tc.current != tc.replayed {
				want = "  " + tc.current + " → " + tc.replayed
			}
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		})
	}
}

// TestReplayArgRules: a rule or an exception that matches MCP argument values makes MCP records
// approximate; the registry has no argument matchers (guard-runtime §13.4 step 2).
func TestReplayArgRules(t *testing.T) {
	f := newExplainFixture(t, currentPolicy(t))
	head := `version: 1
name: draft
mode: enforce
rules:
  - id: pg-ask
    when: { kind: mcp_call, mcp: { server: pg } }
    then: ask
    reason: "Test."
`
	rule := `  - id: pg-drop
    when: { kind: mcp_call, mcp: { server: pg, arg_matches: { sql: "(?i)drop" } } }
    then: blocked
    reason: "Test."
`
	tests := []struct {
		name, text string
		want       bool
	}{
		{"no argument matcher", head, false},
		{"rule arg_matches", head + rule, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "draft.yaml")
			if err := os.WriteFile(path, []byte(tt.text), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := replayNewPolicy(path, f.dev, f.dev.Now())
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			if got := usesArgValues(c); got != tt.want {
				t.Errorf("usesArgValues = %v, want %v", got, tt.want)
			}
		})
	}
	// An exception relaxes a rule of a higher layer, so it reaches a merged current policy, not a
	// new policy alone; the compiled exception carries the matcher in its normal form.
	exception := &policy.Compiled{Exceptions: []policy.CompiledException{{CompiledRule: policy.CompiledRule{
		ID: "user/pg-read", When: json.RawMessage(`{"kind":["mcp_call"],"mcp":{"server":["pg"],"arg_equals":{"readonly":true}}}`),
	}}}}
	if !usesArgValues(exception) {
		t.Error("usesArgValues = false for an exception with arg_equals, want true")
	}
}

// TestNewGuardReplay: the subcommand that the guard command registers is named replay.
func TestNewGuardReplay(t *testing.T) {
	var out bytes.Buffer
	code := ExitOK
	if n := newGuardReplay(t.Context(), &out, &out, Build{}, &code).Name(); n != "replay" {
		t.Errorf("name = %q, want replay", n)
	}
}
