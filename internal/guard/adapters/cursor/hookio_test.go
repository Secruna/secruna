// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	hookIODir  = "../../../../testdata/fixtures/hook-io"
	payloadDir = "../../../../testdata/fixtures/hook-payloads/cursor"

	// hookIOFiles is the number of cursor-* files of the golden set. The set started with 13; the
	// directory holds 16 since the later files (deferred, replay_recorded and the -mcp and
	// -shell variants of deny_grant_needed) were added. All of them are reproduced.
	hookIOFiles = 16
)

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
	StateBefore *struct {
		Record struct {
			Outcome    Outcome `json:"outcome"`
			RuleID     string  `json:"rule_id"`
			DecisionID string  `json:"d_id"`
			Deferred   bool    `json:"deferred"`
		} `json:"record"`
	} `json:"state_before"`
	Preconditions *struct {
		Row struct {
			Surface  string `json:"surface"`
			Versions string `json:"versions"`
			Event    string `json:"event"`
			After    bool   `json:"fires_after_preToolUse"`
		} `json:"nativeprompt_row"`
		Decision string `json:"decision"`
		Route    string `json:"route"`
	} `json:"preconditions"`
}

// testEnv is the environment of the hook: the home directory of the fixtures, an interactive
// session and a fixed time.
func testEnv() action.Env {
	return action.Env{
		OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	}
}

func readGolden(t *testing.T, name string) golden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(hookIODir, name))
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(raw, &g); err != nil || g.Client != Client {
		t.Fatalf("%s is not a golden file of this client: %v", name, err)
	}
	return g
}

// goldenMessage is the message the hook hands to Render: the user_message of the expected
// answer. The hook builds the text (§3.2); the adapter places it in Cursor's format.
func goldenMessage(t *testing.T, stdout string) string {
	t.Helper()
	if stdout == "" {
		return ""
	}
	var m struct {
		UserMessage string `json:"user_message"`
	}
	if err := json.Unmarshal([]byte(stdout), &m); err != nil {
		t.Fatalf("expected stdout is not JSON: %v", err)
	}
	return m.UserMessage
}

func checkOutput(t *testing.T, got Output, stdout, stderr string, code int) {
	t.Helper()
	if string(got.Stdout) != stdout {
		t.Errorf("stdout:\n got %q\nwant %q", got.Stdout, stdout)
	}
	if string(got.Stderr) != stderr {
		t.Errorf("stderr:\n got %q\nwant %q", got.Stderr, stderr)
	}
	if got.ExitCode != code {
		t.Errorf("exit code = %d, want %d", got.ExitCode, code)
	}
}

// decodeAction decodes a payload and normalises it when the event carries a tool call.
func decodeAction(t *testing.T, event string, stdin []byte) (Payload, action.Action) {
	t.Helper()
	p, err := Decode(event, bytes.NewReader(stdin))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if p.Handling != Evaluate && p.Handling != LogOutcome {
		return p, action.Action{}
	}
	a, err := p.Action(testEnv())
	if err != nil {
		t.Fatalf("Action: %v", err)
	}
	if err := action.Validate(a); err != nil {
		t.Errorf("the Action is not a valid secruna.action/v1: %v", err)
	}
	return p, a
}

// TestHookIOGolden reproduces stdout, stderr and the exit code of every cursor-* file of the
// golden set byte for byte (guard-runtime §22 row 1, §4.2, §4.5), and normalises the payload
// of each file that carries a tool call. The deferred and replay_recorded files run through
// the first-event rule (Run) with the state their preconditions name.
func TestHookIOGolden(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(hookIODir, "cursor-*.json"))
	if err != nil || len(files) != hookIOFiles {
		t.Fatalf("golden set: %d cursor-* files (error %v), want %d", len(files), err, hookIOFiles)
	}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := readGolden(t, name)
			p, a := decodeAction(t, g.Event, g.Stdin)
			want := map[string]Handling{
				EventPreToolUse: Evaluate, EventBeforeShell: Evaluate, EventBeforeMCP: Evaluate, EventBeforeReadFile: Evaluate,
				EventPostToolUse: LogOutcome, EventSessionStart: SessionRecord,
			}[g.Event]
			if p.Handling != want {
				t.Errorf("Handling = %q, want %q", p.Handling, want)
			}
			message := goldenMessage(t, g.Expected.Stdout)

			var got Output
			switch g.Outcome {
			case "replay_recorded":
				s := g.StateBefore.Record
				rec := Record{Outcome: s.Outcome, RuleID: s.RuleID, DecisionID: s.DecisionID, Deferred: s.Deferred}
				turn := Run(Call{
					Event: g.Event, Found: &rec,
					Evaluate: func() Verdict { t.Error("a replay evaluated the call"); return Verdict{} },
					Resolve:  func(Verdict) Resolved { t.Error("a replay resolved the call"); return Resolved{} },
					Replay:   func(Record) string { return message },
				})
				if turn.Log || turn.Save != nil {
					t.Errorf("a replay logs (%v) or writes a record (%v)", turn.Log, turn.Save)
				}
				got = turn.Output
			case "deferred":
				row := g.Preconditions.Row
				rows := []CofiringRow{{Surface: row.Surface, Versions: row.Versions, ToolKind: a.Kind, SpecificEvent: row.Event, Order: OrderPreToolUseFirst}}
				if !row.After || Deferrable(nil, true, row.Surface, p.CursorVersion, a.Kind) || Deferrable(rows, false, row.Surface, p.CursorVersion, a.Kind) {
					t.Error("a deferral without a co-firing row or without a native install")
				}
				turn := Run(Call{
					Event: g.Event, CanDefer: Deferrable(rows, true, row.Surface, p.CursorVersion, a.Kind),
					Followed: Followed(permissionEvents(), p, a),
					Evaluate: func() Verdict { return Verdict{Decision: g.Preconditions.Decision, Route: g.Preconditions.Route} },
					Resolve:  func(Verdict) Resolved { t.Error("a deferral resolved the Ask"); return Resolved{} },
				})
				if turn.Log || turn.Save == nil || !turn.Save.Deferred {
					t.Errorf("deferral: log %v, record %+v; want no log and a deferred record", turn.Log, turn.Save)
				}
				got = turn.Output
			default:
				got = Render(g.Event, Outcome(g.Outcome), message)
			}
			checkOutput(t, got, g.Expected.Stdout, g.Expected.Stderr, g.Expected.ExitCode)
		})
	}
}

// TestCallKeyAcrossEvents: the replayed beforeShellExecution has the key of the preToolUse
// that decided the call (same conversation, generation, kind and command), and another call of
// the same generation has another key (§4.2 rule 1).
func TestCallKeyAcrossEvents(t *testing.T) {
	t.Parallel()

	key := func(name string) string {
		g := readGolden(t, name)
		p, a := decodeAction(t, g.Event, g.Stdin)
		return CallKey(p, a)
	}
	shell := key("cursor-preToolUse-deny_grant_needed-shell.json")
	if len(shell) != 32 || strings.Trim(shell, "0123456789abcdef") != "" {
		t.Fatalf("key %q is not 32 hexadecimal characters", shell)
	}
	if replay := key("cursor-beforeShellExecution-replay_recorded.json"); replay != shell {
		t.Errorf("beforeShellExecution key %q, preToolUse key %q: want equal", replay, shell)
	}
	if other := key("cursor-preToolUse-deny_grant_needed.json"); other == shell {
		t.Error("a Write call has the key of a Shell call")
	}
}

// TestCallKeyNoneForWrite: Write and Delete fire only preToolUse, so §4.2 rule 1 gives them no
// Kc; two calls on one path in one generation (a clean write, then a write that holds a secret,
// or a delete) are each decided, never replayed from the first.
func TestCallKeyNoneForWrite(t *testing.T) {
	t.Parallel()

	payload := func(tool, input string) []byte {
		return []byte(`{"conversation_id":"c-1","generation_id":"g-1","hook_event_name":"preToolUse",` +
			`"workspace_roots":["/work/repo"],"cwd":"/work/repo","tool_name":"` + tool +
			`","tool_use_id":"tu-` + tool + `","tool_input":` + input + `}`)
	}
	calls := map[string][]byte{
		"clean write":  payload("Write", `{"file_path":"/work/repo/a.txt","contents":"hello"}`),
		"secret write": payload("Write", `{"file_path":"/work/repo/a.txt","contents":"token"}`),
		"delete":       payload("Delete", `{"file_path":"/work/repo/a.txt"}`),
	}
	for _, name := range []string{"clean write", "secret write", "delete"} {
		p, a := decodeAction(t, EventPreToolUse, calls[name])
		if a.Kind != "file_write" {
			t.Fatalf("%s: kind %q, want file_write", name, a.Kind)
		}
		if k := CallKey(p, a); k != "" {
			t.Errorf("%s: key %q, want none (no record, always decide)", name, k)
		}
	}
}

// corpus returns the Cursor payloads of the fixture corpus by event and file name, with the
// secret templates of testdata/README.md replaced by synthetic values assembled from parts.
func corpus(tb testing.TB) map[string][]byte {
	tb.Helper()
	secrets := strings.NewReplacer(
		"{{secret:github_token:1}}", "gh"+"p_"+"0123456789abcdefghij"+"ABCDEFGHIJKLMNOP",
		"{{secret:aws_access_key_id:1}}", "AK"+"IA"+"EXAMPLE"+"SYNTHET1C",
	)
	payloads := map[string][]byte{}
	err := filepath.WalkDir(payloadDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
		rel, _ := filepath.Rel(payloadDir, path)
		payloads[filepath.ToSlash(rel)] = []byte(secrets.Replace(string(raw)))
		return err
	})
	if err != nil || len(payloads) < 100 {
		tb.Fatalf("the corpus has %d payloads (error %v), want at least 100", len(payloads), err)
	}
	return payloads
}

// eventOf is the event of a corpus file: its directory.
func eventOf(name string) string {
	event, _, _ := strings.Cut(name, "/")
	return event
}
