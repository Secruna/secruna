// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// otherPolicy decides every shell call by another rule than the baseline policy does.
const otherPolicy = "version: 1\nname: other\nmode: enforce\nrules:\n  - {id: other-rule, when: {kind: shell}, then: blocked, reason: Other.}\n"

// outcomeCall is one tool call of a client: its permission event and the post-execution event.
type outcomeCall struct {
	client, pre, post string
	payload           func(event, command string) map[string]any
}

func outcomeCalls(cwd string) []outcomeCall {
	native := func(event, command string) map[string]any {
		return map[string]any{
			"session_id": "acme", "cwd": cwd, "permission_mode": "default", "hook_event_name": event,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "call-1",
		}
	}
	return []outcomeCall{
		{"claude-code", "PreToolUse", "PostToolUse", native},
		{"codex", "PreToolUse", "PostToolUse", native},
		{"cursor", "beforeShellExecution", "postToolUse", func(event, command string) map[string]any {
			p := map[string]any{
				"conversation_id": "conv-1", "generation_id": "gen-1", "cursor_version": "3.21.18",
				"workspace_roots": []string{cwd}, "hook_event_name": event, "cwd": cwd,
			}
			if event == "beforeShellExecution" {
				p["command"] = command
			} else {
				p["tool_name"], p["tool_input"], p["tool_use_id"] = "Shell", map[string]any{"command": command}, "call-1"
			}
			return p
		}},
	}
}

// TestOutcomeNamesTheDecision: a guard.outcome names the rule of the guard.decision record of its
// own call and that record's event id, also when the tool ran longer than the duplicate window
// and the policy changed or broke meanwhile. An outcome whose call has no such record (another
// input, no record, a damaged record) names the rule of a new evaluation and no event id.
func TestOutcomeNamesTheDecision(t *testing.T) {
	start := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	records := func(t *testing.T, home string) []string {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(home, "state", "dedup", "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no decision record: %v", err)
		}
		return files
	}
	remove := func(t *testing.T, home string) {
		t.Helper()
		for _, file := range records(t, home) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	damage := func(t *testing.T, home string) {
		t.Helper()
		for _, file := range records(t, home) {
			if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, call := range outcomeCalls(t.TempDir()) {
		for _, tc := range []struct {
			name    string
			policy  string // written between the two events
			command string // of the post-execution event
			change  func(t *testing.T, home string)
			linked  bool
		}{
			{"policy changed", otherPolicy, probeCommand, nil, true},
			{"policy broken", invalidPolicy, probeCommand, nil, true},
			{"other input", otherPolicy, "curl https://example.com/other", nil, false},
			{"no record", otherPolicy, probeCommand, remove, false},
			{"damaged record", otherPolicy, probeCommand, damage, false},
		} {
			t.Run(call.client+"/"+tc.name, func(t *testing.T) {
				home, ids, now := pipelineHome(t), 0, start
				run := func(event, command string) {
					t.Helper()
					raw, err := json.Marshal(call.payload(event, command))
					if err != nil {
						t.Fatal(err)
					}
					in := pipelineInputs{
						env: func(string) string { return "" }, version: "0.0.0-test", now: func() time.Time { return now },
						newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
					}
					if got := runPipeline(t.Context(), Invocation{Client: call.client, Event: event, Home: home}, bytes.NewReader(raw), in); got.kind != "" {
						t.Fatalf("%s failed: %s", event, got.kind)
					}
				}
				run(call.pre, probeCommand)
				if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte(tc.policy), 0o600); err != nil {
					t.Fatal(err)
				}
				if tc.change != nil {
					tc.change(t, home)
				}
				now = start.Add(5 * time.Minute)
				run(call.post, tc.command)
				all := pipelineRecords(t, home)
				for _, rec := range all {
					raw, err := json.Marshal(rec)
					if err != nil {
						t.Fatal(err)
					}
					for _, problem := range recordProblems([][]byte{raw}) {
						t.Error(problem)
					}
				}
				decisions, outcomes := recordsOfType(all, "guard.decision"), recordsOfType(all, "guard.outcome")
				if len(decisions) != 1 || len(outcomes) != 1 {
					t.Fatalf("%d decisions and %d outcomes, want one each", len(decisions), len(outcomes))
				}
				rule, id := any("user/other-rule"), any(nil)
				if tc.linked {
					rule, id = decisions[0]["rule_id"], decisions[0]["id"]
				}
				if outcomes[0]["rule_id"] != rule || outcomes[0]["decision_event_id"] != id {
					t.Fatalf("outcome names rule %v and decision %v, want %v and %v", outcomes[0]["rule_id"], outcomes[0]["decision_event_id"], rule, id)
				}
			})
		}
	}
}
