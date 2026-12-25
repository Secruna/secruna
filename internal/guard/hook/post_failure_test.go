// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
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
				home := t.TempDir()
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
