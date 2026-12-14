// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	hookIODir  = "../../../../testdata/fixtures/hook-io"
	payloadDir = "../../../../testdata/fixtures/hook-payloads/claude-code"

	// hookIOFiles is the number of claude-code-* files of the golden set. The set started with 15;
	// the directory holds 16 since claude-code-imported-cursor-deny_grant_needed.json was added.
	hookIOFiles = 16
)

// goldenMessages are the messages of guard-runtime §3.2 that the hook hands to Render for
// the golden files whose outcome carries one. The hook builds them (internal/guard/hook); the
// adapter only places them in the client's format.
func goldenMessages() map[string]string {
	return map[string]string{
		"claude-code-PreToolUse-ask_native.json": "Secruna Guard: This command changes shared or remote state (rule org/publish-default).",
		"claude-code-PreToolUse-deny.json": "Secruna Guard: BLOCKED — Credential files are off limits to agents (rule org/protect-secrets). " +
			"Do not retry. If the task needs a credential, ask the user to provide it through an environment variable.",
		"claude-code-PreToolUse-deny_approver_denied.json": `Secruna Guard: DENIED by an approver (request r_9QX4KM): "Not before the release review." Do not retry.`,
		"claude-code-PreToolUse-deny_unattended.json": "Secruna Guard: BLOCKED — This command changes shared or remote state (rule org/publish-default). " +
			"This is an unattended run with no person to approve it; do not work around this, list it for the user in your report.",
		"claude-code-PreToolUse-deny_unreachable.json": "Secruna Guard: DENIED — approvers cannot be reached (rule team:payments/push-to-main-needs-lead). " +
			"Tell the user; do not retry.",
		"claude-code-PreToolUse-deny_waiting.json": "Secruna Guard: WAITING FOR APPROVAL — request r_9QX4KM was sent to payments-leads and expires at 15:01 UTC. " +
			"Do not retry before the user confirms it was approved; then retry the same command once.",
		"claude-code-PreToolUse-pre_approve.json": "Secruna Guard: pre-approved by rule user/tests-skip-prompt.",
		"claude-code-imported-cursor-deny_grant_needed.json": "Secruna Guard: APPROVAL NEEDED — This command changes shared or remote state (rule default/shell.publish). " +
			`Decision d_5N1R7X. Stop and tell the user to run "secruna guard approve d_5N1R7X" in a terminal, then retry the same command once.`,
	}
}

// golden is one file of the golden set (guard-runtime §21).
type golden struct {
	Client   string          `json:"client"`
	Event    string          `json:"event"`
	Outcome  string          `json:"outcome"`
	Stdin    json.RawMessage `json:"stdin"`
	Expected struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		ExitCode int    `json:"exit_code"`
	} `json:"expected"`
}

// testEnv is the environment of the hook for a payload whose working directory is cwd: the
// home directory of the fixtures, an interactive session and a fixed time.
func testEnv(cwd string) action.Env {
	env := action.Env{
		OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	}
	if len(cwd) > 2 && cwd[1] == ':' {
		env.OS, env.Home = "windows", `C:\Users\alice`
	}
	return env
}

// TestHookIOGolden reproduces stdout, stderr and the exit code of every claude-code-* file of
// the golden set byte for byte (guard-runtime §22 row 1, §4.1, §4.5), and normalises the
// payload of each file that Guard evaluates.
func TestHookIOGolden(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(hookIODir, "claude-code-*.json"))
	if err != nil || len(files) != hookIOFiles {
		t.Fatalf("golden set: %d claude-code-* files (error %v), want %d", len(files), err, hookIOFiles)
	}
	messages := goldenMessages()
	used := 0
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var g golden
			if err := json.Unmarshal(raw, &g); err != nil || g.Client != Client {
				t.Fatalf("not a golden file of this client: %v", err)
			}

			p, err := Decode(g.Event, g.Stdin, Options{})
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			want := map[string]Handling{
				EventPreToolUse: Evaluate, EventPostToolUse: LogOutcome, EventPostToolUseFailure: LogOutcome,
				EventSessionStart: SessionRecord,
			}[g.Event]
			if strings.Contains(name, "imported-cursor") {
				want = CursorImport
			}
			if p.Handling != want {
				t.Errorf("Handling = %q, want %q", p.Handling, want)
			}
			if p.Handling == Evaluate || p.Handling == LogOutcome {
				a, err := p.Action(testEnv(p.CWD))
				if err != nil {
					t.Fatalf("Action: %v", err)
				}
				if err := action.Validate(a); err != nil {
					t.Errorf("the Action is not a valid secruna.action/v1: %v", err)
				}
			}

			message, ok := messages[name]
			if ok {
				used++
			}
			got := Render(g.Event, Outcome(g.Outcome), message)
			if string(got.Stdout) != g.Expected.Stdout {
				t.Errorf("stdout:\n got %q\nwant %q", got.Stdout, g.Expected.Stdout)
			}
			if string(got.Stderr) != g.Expected.Stderr {
				t.Errorf("stderr:\n got %q\nwant %q", got.Stderr, g.Expected.Stderr)
			}
			if got.ExitCode != g.Expected.ExitCode {
				t.Errorf("exit code = %d, want %d", got.ExitCode, g.Expected.ExitCode)
			}
		})
	}
	if used != len(messages) {
		t.Errorf("%d of %d golden messages name a file of the golden set", used, len(messages))
	}
}
