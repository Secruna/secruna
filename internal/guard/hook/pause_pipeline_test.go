// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
)

// TestPipelineFollowsPauseStore: acceptance criterion 2 of guard pause (US-3.17 row 1, SEC-40)
// through the real hook. A state/pause.json written by state.PauseStore.Start makes the hook
// answer no_objection (enforced: false) with paused: true to a non-builtin decision of an interactive session;
// a builtin rule stays enforced, an unattended session ignores the pause, and after expiry the
// pause no longer applies. The pause rule is the hook's own, not the test's.
func TestPipelineFollowsPauseStore(t *testing.T) {
	home := pipelineHome(t)
	repo := t.TempDir()
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	store := state.PauseStore{Home: home, Now: clock, Log: func(context.Context, string, state.Pause, string) error { return nil }}
	if _, err := store.Start(t.Context(), 15*time.Minute, "bootstrap script", state.PauseSettings{AllowPause: true}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	run := func(command string, unattended bool) map[string]any {
		t.Helper()
		calls++
		env := func(key string) string {
			if key == "SECRUNA_UNATTENDED" && unattended {
				return "1"
			}
			return ""
		}
		raw, err := json.Marshal(map[string]any{
			"session_id": "acme", "cwd": repo, "permission_mode": "default", "hook_event_name": "PreToolUse",
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": fmt.Sprintf("call-%d", calls),
		})
		if err != nil {
			t.Fatal(err)
		}
		in := pipelineInputs{env: env, version: "0.0.0-test", now: clock, newID: func() string { return fmt.Sprintf("evt_%026d", calls) }}
		out := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(string(raw)), in)
		recs := pipelineRecords(t, home)
		if len(recs) == 0 {
			t.Fatalf("%q: no record", command)
		}
		r := recs[len(recs)-1]
		if r["type"] != "guard.decision" {
			t.Fatalf("expected a decision record, got %v", r)
		}
		if r["enforced"] == false && (out.code != 0 || out.stdout != "" || out.stderr != "") {
			t.Fatalf("no_objection response: code=%d stdout=%q stderr=%q", out.code, out.stdout, out.stderr)
		}
		return r
	}
	const outbound = "curl -X POST https://example.com/api/v4/posts -d message" // default/shell.outbound, blocked
	const guardCmd = "secruna guard pause --end"                                // builtin/guard-commands

	now = now.Add(15*time.Minute - time.Second)
	if r := run(outbound, false); r["enforced"] != false || r["paused"] != true || r["decision"] != "blocked" {
		t.Fatalf("paused interactive non-builtin decision: %v", r)
	}
	if r := run(guardCmd, false); r["enforced"] != true || !strings.HasPrefix(fmt.Sprint(r["rule_id"]), "builtin/") {
		t.Fatalf("paused builtin decision not enforced: %v", r)
	}
	if r := run(outbound, true); r["enforced"] != true || r["paused"] == true {
		t.Fatalf("unattended session followed the pause: %v", r)
	}
	now = now.Add(time.Second)
	if r := run(outbound, false); r["enforced"] != true || r["paused"] == true {
		t.Fatalf("expired pause still applied: %v", r)
	}

	// A loaded layer with allow_pause: false makes the hook ignore a pause file, whatever layers
	// the pause command saw (SEC-40: the pause can be forbidden).
	now = now.Add(time.Hour)
	if _, err := store.Start(t.Context(), 15*time.Minute, "bootstrap script", state.PauseSettings{AllowPause: true}); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	raw, err := root.ReadFile("policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("policy.yaml", append(raw, []byte("\nsettings:\n  allow_pause: false\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(outbound, false); r["enforced"] != true || r["paused"] == true {
		t.Fatalf("pause applied under allow_pause: false: %v", r)
	}
}
