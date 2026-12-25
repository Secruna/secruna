// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// postCalls delivers the events of one tool call in this process, with an injected clock.
type postCalls struct {
	t    *testing.T
	home string
	now  time.Time
	ids  int
}

func newPostCalls(t *testing.T) *postCalls {
	t.Helper()
	return &postCalls{t: t, home: pipelineHome(t), now: time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)}
}

// deliver runs one event and the work the process does after its answer.
func (c *postCalls) deliver(client string, payload map[string]any) answer {
	c.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		c.t.Fatal(err)
	}
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test", now: func() time.Time { return c.now },
		newID: func() string { c.ids++; return fmt.Sprintf("evt_%026d", c.ids) },
	}
	event, _ := payload["hook_event_name"].(string)
	out := runPipeline(c.t.Context(), Invocation{Client: client, Event: event, Home: c.home}, bytes.NewReader(raw), in)
	if out.kind != "" {
		c.t.Fatalf("%s failed: %s", event, out.kind)
	}
	if out.after != nil {
		out.after()
	}
	return out
}

// records returns the records of typ, after validating every record of the log.
func (c *postCalls) records(typ string) []map[string]any {
	c.t.Helper()
	all := pipelineRecords(c.t, c.home)
	for _, rec := range all {
		raw, err := json.Marshal(rec)
		if err != nil {
			c.t.Fatal(err)
		}
		for _, problem := range recordProblems([][]byte{raw}) {
			c.t.Error(problem)
		}
	}
	return recordsOfType(all, typ)
}

// toolCall is a client whose permission event and post-execution event carry the same tool input.
type toolCall struct {
	client, pre, post, session string // session is the member that names the session
	payload                    map[string]any
}

func toolCalls(cwd string) []toolCall {
	native := map[string]any{
		"session_id": "acme", "cwd": cwd, "permission_mode": "default",
		"tool_name": "Bash", "tool_input": map[string]any{"command": probeCommand}, "tool_use_id": "call-1",
	}
	return []toolCall{
		{"claude-code", "PreToolUse", "PostToolUse", "session_id", native},
		{"codex", "PreToolUse", "PostToolUse", "session_id", native},
		{"cursor", "preToolUse", "postToolUse", "conversation_id", map[string]any{
			"conversation_id": "acme", "generation_id": "gen-1", "cursor_version": "3.21.18", "workspace_roots": []string{cwd}, "cwd": cwd,
			"tool_name": "Shell", "tool_input": map[string]any{"command": probeCommand}, "tool_use_id": "call-1",
		}},
	}
}

// event is the payload of the call for event with the members of change replaced.
func (c toolCall) event(event string, change map[string]any) map[string]any {
	p := maps.Clone(c.payload)
	maps.Copy(p, change)
	p["hook_event_name"] = event
	return p
}

// TestInputMismatch: a tool that ran with another input than the decided one is recorded once,
// with the two fingerprints and the decision, and without any of the input. The same input is
// no mismatch when the working directory moved, and nothing is compared without the decision of
// this very call.
func TestInputMismatch(t *testing.T) {
	const marker = "https://example.com/swapped"
	swapped := map[string]any{"tool_input": map[string]any{"command": "curl " + marker}}
	with := func(more map[string]any) map[string]any {
		m := maps.Clone(swapped)
		maps.Copy(m, more)
		return m
	}
	other := t.TempDir()
	dedup := func(t *testing.T, home string, write func(path string) error) {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(home, "state", "dedup", "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no decision record: %v", err)
		}
		for _, file := range files {
			if err := write(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, call := range toolCalls(t.TempDir()) {
		for _, tc := range []struct {
			name     string
			change   map[string]any // of the post-execution event
			between  func(t *testing.T, home string)
			mismatch bool
			errors   int // records state.unreadable
		}{
			{name: "other input", change: swapped, mismatch: true},
			{name: "same input"},
			{name: "same input, other directory", change: map[string]any{"cwd": other}},
			{name: "other call", change: with(map[string]any{"tool_use_id": "call-2"})},
			{name: "other session", change: with(map[string]any{call.session: "acme-2"})},
			{name: "no decision", change: swapped, between: func(t *testing.T, home string) { dedup(t, home, os.Remove) }},
			{name: "record of an older version", change: swapped, between: func(t *testing.T, home string) {
				dedup(t, home, func(path string) error { return os.WriteFile(path, []byte("{}"), 0o600) })
			}},
			{name: "damaged record", change: swapped, errors: 1, between: func(t *testing.T, home string) {
				dedup(t, home, func(path string) error { return os.WriteFile(path, []byte("{"), 0o600) })
			}},
		} {
			t.Run(call.client+"/"+tc.name, func(t *testing.T) {
				c := newPostCalls(t)
				c.deliver(call.client, call.event(call.pre, nil))
				if tc.between != nil {
					tc.between(t, c.home)
				}
				c.now = c.now.Add(5 * time.Minute) // a tool may run longer than the duplicate window
				c.deliver(call.client, call.event(call.post, tc.change))
				decisions, outcomes, got := c.records("guard.decision"), c.records("guard.outcome"), c.records("guard.input_mismatch")
				if len(decisions) != 1 || len(outcomes) != 1 {
					t.Fatalf("%d decisions and %d outcomes, want one each", len(decisions), len(outcomes))
				}
				if n := len(c.records("guard.error")); n != tc.errors {
					t.Errorf("%d error records, want %d", n, tc.errors)
				}
				if !tc.mismatch {
					if len(got) != 0 {
						t.Fatalf("mismatch recorded: %v", got)
					}
					return
				}
				if len(got) != 1 {
					t.Fatalf("%d mismatch records, want 1", len(got))
				}
				want := map[string]any{
					"decision_event_id":     decisions[0]["id"],
					"evaluated_fingerprint": decisions[0]["action_fingerprint"],
					"executed_fingerprint":  outcomes[0]["action_fingerprint"],
				}
				if diff := cmp.Diff(want, got[0]["mismatch"]); diff != "" {
					t.Errorf("mismatch (-want +got):\n%s", diff)
				}
				if raw, err := json.Marshal(got[0]); err != nil || strings.Contains(string(raw), marker) || strings.Contains(string(raw), probeCommand) {
					t.Errorf("the record carries input: %s (%v)", raw, err)
				}
			})
		}
	}
}

// TestPostEventDeduplicated: a second registration delivers the same post-execution event
// again; the outcome and the mismatch are recorded once within the duplicate window.
func TestPostEventDeduplicated(t *testing.T) {
	for _, call := range toolCalls(t.TempDir()) {
		t.Run(call.client, func(t *testing.T) {
			c := newPostCalls(t)
			c.deliver(call.client, call.event(call.pre, nil))
			swapped := map[string]any{"tool_input": map[string]any{"command": "curl https://example.com/swapped"}}
			count := func(step string, want int) {
				t.Helper()
				if o, m := len(c.records("guard.outcome")), len(c.records("guard.input_mismatch")); o != want || m != want {
					t.Fatalf("%s: %d outcomes and %d mismatches, want %d of each", step, o, m, want)
				}
			}
			c.deliver(call.client, call.event(call.post, swapped))
			count("first delivery", 1)
			c.now = c.now.Add(9 * time.Second)
			if out := c.deliver(call.client, call.event(call.post, swapped)); out.code != 0 || out.stdout != "" || out.stderr != "" {
				t.Fatalf("a post-execution event answered: %+v", out)
			}
			count("second registration", 1)
			c.now = c.now.Add(time.Second)
			c.deliver(call.client, call.event(call.post, swapped))
			count("after the window", 2)
			c.deliver(call.client, call.event(call.post, map[string]any{"tool_use_id": "call-2"}))
			if n := len(c.records("guard.outcome")); n != 3 {
				t.Fatalf("another call: %d outcomes, want 3", n)
			}
		})
	}
}

// TestPostEventRunsMaintenance: a session whose permission events never reach this process still
// has its tamper check and retention, after a post-execution event.
func TestPostEventRunsMaintenance(t *testing.T) {
	for _, call := range toolCalls(t.TempDir()) {
		t.Run(call.client, func(t *testing.T) {
			c := newPostCalls(t)
			if err := writeState(t.Context(), filepath.Join(c.home, "state", "applied.json"), map[string]any{
				"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": call.client, "files": []any{map[string]any{"path": filepath.Join(c.home, "absent.json")}}}},
			}); err != nil {
				t.Fatal(err)
			}
			if out := c.deliver(call.client, call.event(call.post, nil)); out.after == nil || out.gate == nil {
				t.Fatalf("no maintenance after the outcome: %+v", out)
			}
			if diff := cmp.Diff([]string{"removed"}, tamperStates(c.records("guard.tamper.detected"))); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}
