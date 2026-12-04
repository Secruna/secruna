// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	hookIODir  = "../../../../testdata/fixtures/hook-io"
	corpusDir  = "../../../../testdata/fixtures/hook-payloads/codex/PreToolUse"
	hookIOFile = 8 // the codex-* files of the golden set
)

// goldenMessages are the messages of guard-runtime §3.2 that the hook hands to Render for
// the golden files whose outcome carries one. The hook builds them; the adapter only places
// them in the client's format.
func goldenMessages() map[string]string {
	return map[string]string{
		"codex-PreToolUse-deny.json": "Secruna Guard: BLOCKED — Guard's own policy, state and hook registrations cannot be changed " +
			"by an agent (rule builtin/guard-files-write). Do not retry.",
		"codex-PreToolUse-deny_grant_needed.json": "Secruna Guard: APPROVAL NEEDED — This MCP server is not in the policy (rule default/mcp.unlisted). " +
			`Decision d_7K2M4Q. Stop and tell the user to run "secruna guard approve d_7K2M4Q" in a terminal, then retry the same command once.`,
		"codex-PreToolUse-deny_waiting.json": "Secruna Guard: WAITING FOR APPROVAL — request r_9QX4KM was sent to payments-leads and expires at 15:01 UTC. " +
			"Do not retry before the user confirms it was approved; then retry the same command once.",
		"codex-PreToolUse-unattended.json": "Secruna Guard: BLOCKED — This command changes shared or remote state (rule org/publish-default). " +
			"This is an unattended run and nobody can approve it; do not work around this, list it for the user in your report.",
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

// testEnv is the environment of the hook: the home directory of the fixtures, an interactive
// session and a fixed time.
func testEnv() action.Env {
	return action.Env{
		OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	}
}

// TestHookIOGolden reproduces stdout, stderr and the exit code of every codex-* file of the
// golden set byte for byte (guard-runtime §4.3, §4.5, §22 row 1), and decodes and
// normalises the payload of each file.
func TestHookIOGolden(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(hookIODir, "codex-*.json"))
	if err != nil || len(files) != hookIOFile {
		t.Fatalf("golden set: %d codex-* files (error %v), want %d", len(files), err, hookIOFile)
	}
	messages := goldenMessages()
	used := 0
	for _, file := range files {
		name := filepath.Base(file)
		message, ok := messages[name]
		if ok {
			used++
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var g golden
			if err := json.Unmarshal(raw, &g); err != nil || g.Client != Client {
				t.Fatalf("not a golden file of this client: %v", err)
			}

			p, err := Decode(g.Event, g.Stdin)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			want := map[string]Handling{EventPreToolUse: Evaluate, EventPostToolUse: LogOutcome}[g.Event]
			if p.Handling != want {
				t.Errorf("Handling = %q, want %q", p.Handling, want)
			}
			a, err := p.Action(testEnv())
			if err != nil {
				t.Fatalf("Action: %v", err)
			}
			if err := action.Validate(a); err != nil {
				t.Errorf("the Action is not a valid secruna.action/v1: %v", err)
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
