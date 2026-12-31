// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/schema"
)

// cursorCommand is a call that the default policy answers with Ask.
const cursorCommand = "git push origin main"

// cursorCall runs the permission events of one Cursor shell call in this process.
type cursorCall struct {
	t    *testing.T
	home string
	ids  int
}

func newCursorCall(t *testing.T) *cursorCall {
	t.Helper()
	return &cursorCall{t: t, home: pipelineHome(t)}
}

// recordTime is the injected clock of a run that sets none.
func recordTime() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }

// run delivers event with the payload Cursor sends for the call; change adjusts the inputs.
func (c *cursorCall) run(event string, change func(*pipelineInputs)) answer {
	c.t.Helper()
	p := map[string]any{
		"conversation_id": "conv-1", "generation_id": "gen-1", "cursor_version": "3.21.18",
		"workspace_roots": []string{"/tmp"}, "hook_event_name": event, "cwd": "/tmp",
	}
	if event == cursor.EventPreToolUse {
		p["tool_name"], p["tool_input"], p["tool_use_id"] = "Shell", map[string]any{"command": cursorCommand}, "call-1"
	} else {
		p["command"] = cursorCommand
	}
	raw, err := json.Marshal(p)
	if err != nil {
		c.t.Fatal(err)
	}
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test", now: recordTime,
		newID: func() string { c.ids++; return fmt.Sprintf("evt_%026d", c.ids) },
	}
	if change != nil {
		change(&in)
	}
	return runPipeline(c.t.Context(), Invocation{Client: cursor.Client, Event: event, Home: c.home}, strings.NewReader(string(raw)), in)
}

func (c *cursorCall) decisions() int {
	c.t.Helper()
	return len(recordsOfType(pipelineRecords(c.t, c.home), "guard.decision"))
}

func (c *cursorCall) stateErrors() int {
	c.t.Helper()
	n := 0
	for _, r := range recordsOfType(pipelineRecords(c.t, c.home), "guard.error") {
		if e, _ := r["error"].(map[string]any); e["code"] == "state.unreadable" {
			n++
		}
	}
	return n
}

// recordPath is the one first-event record of the home.
func (c *cursorCall) recordPath() string {
	c.t.Helper()
	files, err := filepath.Glob(filepath.Join(c.home, "state", "dedup", "cursor-*.json"))
	if err != nil || len(files) != 1 {
		c.t.Fatalf("first-event records: %q (%v), want one", files, err)
	}
	return files[0]
}

func (c *cursorCall) record() cursorRecord {
	c.t.Helper()
	raw, err := os.ReadFile(c.recordPath())
	if err != nil {
		c.t.Fatal(err)
	}
	var rec cursorRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		c.t.Fatal(err)
	}
	return rec
}

// replace writes rec over the record of the call.
func (c *cursorCall) replace(rec cursorRecord) {
	c.t.Helper()
	if err := writeState(c.t.Context(), c.recordPath(), rec); err != nil {
		c.t.Fatal(err)
	}
}

func permission(t *testing.T, a answer) string {
	t.Helper()
	var out struct {
		Permission string `json:"permission"`
	}
	if a.kind != "" || a.code != 0 || json.Unmarshal([]byte(a.stdout), &out) != nil {
		t.Fatalf("not a Cursor answer: %+v", a)
	}
	return out.Permission
}

// A second event that took its stamp before the first event wrote its record, and then waited
// for the per-key lock, replays that record: the age is measured once the lock is held.
func TestCursorRecordStampedBeforeHolder(t *testing.T) {
	c := newCursorCall(t)
	first := c.run(cursor.EventPreToolUse, nil)
	opened := false
	second := c.run(cursor.EventBeforeShell, func(in *pipelineInputs) {
		in.opened = func(holdSource) { opened = true } // after the stamp, before the per-key lock
		in.now = func() time.Time {
			if opened {
				return recordTime().Add(time.Second)
			}
			return recordTime().Add(-time.Second)
		}
	})
	if !opened {
		t.Fatal("the event log was never opened; the clock never moved past the record")
	}
	if permission(t, first) != "deny" || first.stdout != second.stdout {
		t.Errorf("answers differ: first %+v second %+v", first, second)
	}
	if n := c.decisions(); n != 1 {
		t.Errorf("%d decision records, want 1: the waiting event was evaluated again", n)
	}
}

// The per-key lock is held while the first event decides. A second event of the call that
// cannot get it within its budget reads no record: it decides on its own, never weaker, and
// logs that the state was unreadable.
func TestCursorRecordLockHeldWhileDeciding(t *testing.T) {
	c := newCursorCall(t)
	var held error
	var second answer
	first := c.run(cursor.EventPreToolUse, func(in *pipelineInputs) {
		in.resolving = func(schema.Decision, Request) {
			locks, err := filepath.Glob(filepath.Join(c.home, "state", "dedup", "cursor-*.lock"))
			if err != nil || len(locks) != 1 {
				t.Fatalf("lock files: %q (%v), want one", locks, err)
			}
			lock, err := fslock.Acquire(t.Context(), locks[0], fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
			if held = err; err == nil {
				_ = lock.Release()
			}
			second = c.run(cursor.EventBeforeShell, nil)
		}
	})
	if !errors.Is(held, fslock.ErrTimeout) {
		t.Errorf("acquiring the per-key lock during the decision: %v, want a timeout", held)
	}
	if a, b := permission(t, first), permission(t, second); a != "deny" || b != "deny" {
		t.Errorf("answers %q and %q, want deny for both", a, b)
	}
	if n := c.stateErrors(); n != 1 {
		t.Errorf("%d state.unreadable records, want 1", n)
	}
}

// A deferred record is no answer: the specific event evaluates, logs and stores its own
// decision, and only that decision is replayed.
func TestCursorDeferredRecordIsEvaluated(t *testing.T) {
	c := newCursorCall(t)
	c.run(cursor.EventPreToolUse, nil)
	c.replace(cursorRecord{Record: cursor.Record{Deferred: true}, CreatedAt: recordTime()})

	got := c.run(cursor.EventBeforeShell, nil)
	if p := permission(t, got); p != "deny" {
		t.Errorf("the specific event after a deferral answered %q, want deny", p)
	}
	if n := c.decisions(); n != 2 {
		t.Errorf("%d decision records, want 2: the specific event decides and logs", n)
	}
	if rec := c.record(); rec.Deferred || rec.Event != cursor.EventBeforeShell || rec.Outcome != cursor.DenyGrantNeeded {
		t.Errorf("record after the specific event: %+v, want its own decision", rec)
	}
	if again := c.run(cursor.EventPreToolUse, nil); again.stdout != got.stdout || c.decisions() != 2 {
		t.Errorf("the stored decision was not replayed: %+v, %d decision records", again, c.decisions())
	}
	if n := c.stateErrors(); n != 0 {
		t.Errorf("%d state.unreadable records, want none", n)
	}
}

// A record that the hook cannot have written is not replayed: the event is evaluated, the
// answer is the policy's and state.unreadable is logged. The complete record is the control.
func TestCursorRecordInvalidIsNotReplayed(t *testing.T) {
	allow := cursor.Record{Outcome: cursor.NoObjection, RuleID: "default/shell.publish", Event: cursor.EventPreToolUse}
	for _, tc := range []struct {
		name   string
		change func(*cursor.Record)
		want   string
	}{
		{"complete", func(*cursor.Record) {}, "allow"},
		{"no rule", func(r *cursor.Record) { r.RuleID = "" }, "deny"},
		{"no event", func(r *cursor.Record) { r.Event = "" }, "deny"},
		{"post event", func(r *cursor.Record) { r.Event = cursor.EventPostToolUse }, "deny"},
		{"unknown event", func(r *cursor.Record) { r.Event = "beforeSubmitPrompt" }, "deny"},
		{"unknown outcome", func(r *cursor.Record) { r.Outcome = "allow" }, "deny"},
		{"failed closed", func(r *cursor.Record) { r.Outcome = cursor.FailClosed }, "deny"},
		{"ask of an event that cannot ask", func(r *cursor.Record) { r.Outcome = cursor.AskNative }, "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCursorCall(t)
			c.run(cursor.EventPreToolUse, nil)
			rec := allow
			tc.change(&rec)
			c.replace(cursorRecord{Record: rec, CreatedAt: recordTime()})
			errorsWant := 1
			if tc.want == "allow" {
				errorsWant = 0
			}
			// preToolUse cannot ask, so a recorded ask_native would be answered with allow there.
			if got := permission(t, c.run(cursor.EventPreToolUse, nil)); got != tc.want {
				t.Errorf("answer %q, want %q", got, tc.want)
			}
			if n := c.stateErrors(); n != errorsWant {
				t.Errorf("%d state.unreadable records, want %d", n, errorsWant)
			}
		})
	}
}

// A first-event record that a power failure left empty or full of zeros is no answer: the event is evaluated and
// logged, and state.unreadable is recorded. The hook therefore does not wait for the disk when it writes one.
func TestCursorRecordLostInPowerFailure(t *testing.T) {
	for name, raw := range map[string]string{"empty": "", "zeros": strings.Repeat("\x00", 512)} {
		t.Run(name, func(t *testing.T) {
			c := newCursorCall(t)
			first := c.run(cursor.EventPreToolUse, nil)
			if err := os.WriteFile(c.recordPath(), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			again := c.run(cursor.EventPreToolUse, nil)
			if a, b := permission(t, first), permission(t, again); a != "deny" || b != "deny" {
				t.Errorf("answers %q and %q, want deny for both", a, b)
			}
			if n, e := c.decisions(), c.stateErrors(); n != 2 || e != 1 {
				t.Errorf("%d decision records and %d state.unreadable records, want 2 and 1", n, e)
			}
		})
	}
}

// A first-event record is replayed for 10 s and never from the future.
func TestCursorRecordWindow(t *testing.T) {
	home, key := t.TempDir(), strings.Repeat("a", 32)
	rec := cursorRecord{Record: cursor.Record{Outcome: cursor.Deny, RuleID: "user/r", Event: cursor.EventBeforeShell}, CreatedAt: recordTime()}
	if err := writeState(t.Context(), cursorRecordPath(home, key), rec); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age time.Duration
		hit bool
	}{{0, true}, {10*time.Second - time.Nanosecond, true}, {10 * time.Second, false}, {-time.Nanosecond, false}} {
		got, err := loadCursorRecord(t.Context(), home, key, recordTime().Add(tc.age))
		if err != nil || (got != nil) != tc.hit {
			t.Errorf("age %s: record %+v, error %v; want a hit: %v", tc.age, got, err, tc.hit)
		}
	}
}

// The records are not authenticated; what keeps an agent from writing one is the built-in rule
// on Guard's files, for a shell command and for a file tool of every client.
func TestDedupStateWriteIsBlocked(t *testing.T) {
	home := pipelineHome(t)
	target := filepath.ToSlash(filepath.Join(home, "state", "dedup", "cursor-"+strings.Repeat("a", 32)+".json"))
	shell, write := map[string]any{"command": "echo '{}' > " + target}, map[string]any{"file_path": target, "content": "{}"}
	patch := map[string]any{"command": "*** Begin Patch\n*** Add File: " + target + "\n+{}\n*** End Patch"}
	for i, tc := range []struct {
		client, event, tool string
		input               map[string]any
	}{
		{"claude-code", "PreToolUse", "Bash", shell},
		{"claude-code", "PreToolUse", "Write", write},
		{"cursor", "preToolUse", "Shell", shell},
		{"cursor", "preToolUse", "Write", write},
		{"codex", "PreToolUse", "Bash", shell},
		{"codex", "PreToolUse", "apply_patch", patch},
	} {
		t.Run(tc.client+"/"+tc.tool, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"session_id": "acme", "conversation_id": "conv-1", "generation_id": fmt.Sprintf("gen-%d", i), "cwd": "/tmp",
				"workspace_roots": []string{"/tmp"}, "hook_event_name": tc.event, "tool_name": tc.tool, "tool_input": tc.input,
				"tool_use_id": fmt.Sprintf("call-%d", i),
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.client != "cursor" { // conversation_id marks a payload of Cursor
				raw = []byte(strings.Replace(string(raw), `"conversation_id":"conv-1",`, "", 1))
			}
			before := len(pipelineRecords(t, home))
			ids := i * 100
			got := runPipeline(t.Context(), Invocation{Client: tc.client, Event: tc.event, Home: home}, strings.NewReader(string(raw)), pipelineInputs{
				env: func(string) string { return "" }, version: "0.0.0-test", now: recordTime,
				newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
			})
			if !answerRefuses(got) {
				t.Errorf("the write was not refused: %+v", got)
			}
			recs := recordsOfType(pipelineRecords(t, home)[before:], "guard.decision")
			if len(recs) != 1 || recs[0]["decision"] != "blocked" || recs[0]["rule_id"] != "builtin/guard-files-write" {
				t.Errorf("want one Blocked decision by builtin/guard-files-write, got %v", recs)
			}
		})
	}
}

// A client without an adapter is refused by the decoder and by the renderer on their own, not
// only by parseArgs: it is never read or answered as Claude Code.
func TestUnknownClientFailsClosed(t *testing.T) {
	raw := `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_use_id":"call-1"}`
	for _, client := range []string{"copilot", "", "Claude-Code"} {
		inv := Invocation{Client: client, Event: "PreToolUse", Home: pipelineHome(t)}
		if _, err := decodePayload(t.Context(), inv, []byte(raw)); err == nil {
			t.Errorf("client %q: the payload was decoded", client)
		}
		got := runPipeline(t.Context(), inv, strings.NewReader(raw), pipelineInputs{
			env: func(string) string { return "" }, version: "0.0.0-test", now: recordTime,
			newID: func() string { return "evt_00000000000000000000000001" },
		})
		if got.kind != FailureInputInvalid {
			t.Errorf("client %q: answer %+v, want input_invalid", client, got)
		}
		for _, outcome := range []Outcome{NoObjection, Deny, FailOpen} {
			out := renderResult(client, "PreToolUse", Result{Outcome: outcome, Message: "m"})
			if diff := cmp.Diff([]any{"", failClosedText + "\n", exitFailClosed}, []any{out.stdout, out.stderr, out.code}); diff != "" {
				t.Errorf("client %q, outcome %s (-want +got):\n%s", client, outcome, diff)
			}
		}
	}
	for _, client := range []string{"claude-code", "codex"} { // the control: a known client is decoded
		if _, err := decodePayload(t.Context(), Invocation{Client: client, Event: "PreToolUse", Home: t.TempDir()}, []byte(raw)); err != nil {
			t.Errorf("client %s: %v", client, err)
		}
	}
}
