// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Policy-loading failures on completed calls are silent and recorded as errors,
// never rendered as a refusal (guard-runtime §4 rule 1).
func TestPostPolicyFailureIsSilent(t *testing.T) {
	for _, name := range []string{
		"claude-code-PostToolUse-log_only.json",
		"claude-code-PostToolUseFailure-log_only.json",
		"codex-PostToolUse-log_only.json",
		"cursor-postToolUse-log_only.json",
		"cursor-postToolUseFailure-log_only.json",
	} {
		for _, broken := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/invalid=%t", name, broken), func(t *testing.T) {
				fixture := name
				if name == "cursor-postToolUseFailure-log_only.json" {
					fixture = "cursor-postToolUse-log_only.json"
				}
				f := readHookIO(t, fixture)
				if name != fixture {
					f.Event = "postToolUseFailure"
					f.Stdin = asPost(t, f.Stdin, f.Event)
				}
				home := privateDir(t)
				if broken {
					if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("version: ["), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				ids := 0
				in := pipelineInputs{
					env: func(string) string { return "" }, version: "0.0.0-test",
					now:   func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
					newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
				}
				got := runPipeline(t.Context(), Invocation{Client: f.Client, Event: f.Event, Home: home}, bytes.NewReader(f.Stdin), in)
				if got.kind != "" || got.stdout != "" || got.stderr != "" || got.code != 0 {
					t.Fatalf("post-execution policy failure answered: %+v", got)
				}
				want := "hook.policy_missing"
				if broken {
					want = "hook.policy_invalid"
				}
				found := false
				for _, rec := range recordsOfType(pipelineRecords(t, home), "guard.error") {
					failure, _ := rec["error"].(map[string]any)
					found = found || failure["code"] == want
				}
				if !found {
					t.Fatalf("policy failure %q was not recorded", want)
				}
				// The tool ran: its outcome is recorded under the rule that says Guard could not decide.
				outcomes := recordsOfType(pipelineRecords(t, home), "guard.outcome")
				if len(outcomes) != 1 || outcomes[0]["rule_id"] != "builtin/internal-error" || outcomes[0]["decision_event_id"] != nil {
					t.Fatalf("outcomes of a call without a usable policy: %v", outcomes)
				}
			})
		}
	}
}

// A failed Cursor call is logged with an outcome of event-v1, whatever its failure_type
// (guard-runtime §8.2), and with the duration the client reports.
func TestCursorFailureOutcomeRecord(t *testing.T) {
	for _, members := range []string{
		`"failure_type":"error","duration":17`, `"failure_type":"timeout","duration":17`,
		`"failure_type":"permission_denied","duration":17`, `"is_interrupt":true,"duration":17`,
	} {
		h := &hookIOHome{t: t, home: privateDir(t)}
		h.write(h.home, "policy.yaml", "version: 1\nname: prop\nmode: observe\n")
		ids := 0
		in := pipelineInputs{
			env: func(string) string { return "" }, version: "0.0.0-test",
			now:   func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
			newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
		}
		stdin := `{"conversation_id":"c","generation_id":"g","hook_event_name":"postToolUseFailure","cwd":"/w","tool_name":"Shell",` +
			`"tool_use_id":"t","tool_input":{"command":"ls"},` + members + `}`
		got := runPipeline(t.Context(), Invocation{Client: "cursor", Event: "postToolUseFailure", Home: h.home}, bytes.NewReader([]byte(stdin)), in)
		if got.kind != "" || got.stdout != "" || got.code != 0 {
			t.Errorf("%s: answered %+v", members, got)
		}
		for _, problem := range recordProblems(h.records()) {
			t.Errorf("%s: %s", members, problem)
		}
		outcomes := recordsOfType(pipelineRecords(t, h.home), "guard.outcome")
		if len(outcomes) != 1 || outcomes[0]["tool_duration_ms"] != float64(17) {
			t.Errorf("%s: outcome records %v, want one of 17 ms", members, outcomes)
		}
	}
}

// The input that a completed Cursor call repeats is read only to match the call with its
// decision: the outcome record holds the outcome and the duration, never the command, the
// path or the output (FR-3.24, guard-runtime §4 rule 7).
func TestCursorOutcomeRecordHoldsNoInput(t *testing.T) {
	const marker = "marker-7f3a"
	for _, event := range []string{"postToolUse", "postToolUseFailure"} {
		for tool, input := range map[string]string{
			"Shell": `{"command":"echo ` + marker + `"}`, "Read": `{"file_path":"/w/` + marker + `.txt"}`, "MCP:search": `{"q":"` + marker + `"}`,
		} {
			h := &hookIOHome{t: t, home: privateDir(t)}
			h.write(h.home, "policy.yaml", "version: 1\nname: prop\nmode: observe\n")
			ids := 0
			in := pipelineInputs{
				env: func(string) string { return "" }, version: "0.0.0-test",
				now:   func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
				newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
			}
			stdin := `{"conversation_id":"c","generation_id":"g","hook_event_name":"` + event + `","cwd":"/w","tool_name":"` + tool + `",` +
				`"tool_use_id":"t","tool_input":` + input + `,"tool_output":"` + marker + `","error_message":"` + marker + `","duration":17}`
			runPipeline(t.Context(), Invocation{Client: "cursor", Event: event, Home: h.home}, bytes.NewReader([]byte(stdin)), in)
			records := pipelineRecords(t, h.home)
			if n := len(recordsOfType(records, "guard.outcome")); n != 1 {
				t.Errorf("%s %s: %d outcome records, want 1", event, tool, n)
			}
			if text := fmt.Sprint(records); strings.Contains(text, marker) {
				t.Errorf("%s %s: the log repeats the input: %s", event, tool, text)
			}
		}
	}
}
