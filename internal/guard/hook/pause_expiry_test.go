// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/schema"
)

// TestHookEndsExpiredPause is guard-runtime §12.4 item 5 through the hook: the first hook call
// after a pause expired removes state/pause.json and appends one guard.resumed with
// ended_by: expiry. A later call finds no pause and appends no second guard.resumed. The pause
// is written by the store with a log that records nothing, so every guard.resumed in the log
// is the hook's own.
func TestHookEndsExpiredPause(t *testing.T) {
	home := pipelineHome(t)
	repo := t.TempDir()
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	store := state.PauseStore{Home: home, Now: clock, Log: func(context.Context, string, state.Pause, string) error { return nil }}
	if _, err := store.Start(t.Context(), 15*time.Minute, "bootstrap script", state.PauseSettings{AllowPause: true}); err != nil {
		t.Fatal(err)
	}
	calls, ids := 0, 0
	newID := func() string { ids++; return fmt.Sprintf("evt_%026d", ids) }
	run := func() {
		t.Helper()
		calls++
		raw, err := json.Marshal(map[string]any{
			"session_id": "acme", "cwd": repo, "permission_mode": "default", "hook_event_name": "PreToolUse",
			"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_use_id": fmt.Sprintf("call-%d", calls),
		})
		if err != nil {
			t.Fatal(err)
		}
		in := pipelineInputs{env: func(string) string { return "" }, version: "0.0.0-test", now: clock, newID: newID}
		_ = runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(string(raw)), in)
	}
	resumed := func() []map[string]any {
		var out []map[string]any
		for _, r := range pipelineRecords(t, home) {
			if r["type"] == "guard.resumed" {
				out = append(out, r)
			}
		}
		return out
	}
	pauseFile := filepath.Join(home, "state", "pause.json")

	now = now.Add(15*time.Minute - time.Second)
	run()
	if _, err := os.Stat(pauseFile); err != nil || len(resumed()) != 0 {
		t.Fatalf("an active pause was ended: stat %v, resumed %v", err, resumed())
	}

	now = now.Add(time.Second)
	run()
	if _, err := os.Stat(pauseFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the hook left the expired pause file: %v", err)
	}
	got := resumed()
	if len(got) != 1 {
		t.Fatalf("want one guard.resumed after expiry, got %v", got)
	}
	lifecycle, _ := got[0]["lifecycle"].(map[string]any)
	if lifecycle["ended_by"] != "expiry" {
		t.Fatalf("guard.resumed does not say ended_by: expiry: %v", got[0])
	}
	raw, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.EventV1, raw); err != nil {
		t.Fatalf("guard.resumed does not validate: %v", err)
	}

	run()
	if n := len(resumed()); n != 1 {
		t.Fatalf("a later call logged guard.resumed again: %d records", n)
	}
}

// TestHookIgnoresInvalidPause: the hook takes a pause only from the store, which refuses a
// state/pause.json longer than 60 minutes or one that starts in the future (guard-runtime §12.4
// items 1 and 3, SEC-40). Such a file is not a pause: the decision record is not paused. A
// valid pause in force is the control, so the test can tell a pause from none.
func TestHookIgnoresInvalidPause(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name         string
		start, until time.Time
		paused       bool
	}{
		{"valid control", now.Add(-time.Minute), now.Add(59 * time.Minute), true},
		{"longer than 60 minutes", now.Add(-time.Minute), now.Add(60 * time.Minute), false},
		{"far-future until", now.Add(-time.Minute), now.Add(24 * 365 * time.Hour), false},
		{"starts in the future", now.Add(time.Minute), now.Add(30 * time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := pipelineHome(t)
			raw, err := json.Marshal(state.Pause{StartedAt: tc.start, Until: tc.until, Reason: "test"})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "state", "pause.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(map[string]any{
				"session_id": "acme", "cwd": t.TempDir(), "permission_mode": "default", "hook_event_name": "PreToolUse",
				"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_use_id": "call-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			ids := 0
			in := pipelineInputs{
				env: func(string) string { return "" }, version: "0.0.0-test", now: func() time.Time { return now },
				newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
			}
			_ = runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(string(payload)), in)
			decisions := 0
			for _, r := range pipelineRecords(t, home) {
				if r["type"] != "guard.decision" {
					continue
				}
				decisions++
				if got := r["paused"] == true; got != tc.paused {
					t.Fatalf("paused = %v, want %v: %v", got, tc.paused, r)
				}
			}
			if decisions != 1 {
				t.Fatalf("want one guard.decision, got %d", decisions)
			}
		})
	}
}
