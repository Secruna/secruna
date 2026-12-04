// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"
)

// permissionEvents are the four Cursor events whose answer Cursor enforces (§4.2).
func permissionEvents() []string {
	return []string{EventPreToolUse, EventBeforeShell, EventBeforeMCP, EventBeforeReadFile}
}

// allOutcomes are the outcomes of guard-runtime §3.1, the pseudo-outcomes of the golden set
// and outcomes that do not exist.
func allOutcomes() []Outcome {
	return []Outcome{
		NoObjection, PreApprove, AskNative, DenyGrantNeeded, AllowByGrant, DenyWaiting, Deny, FailClosed, FailOpen,
		"log_only", "deferred", "replay_recorded", "no_such_outcome", "",
	}
}

// checkSchema asserts the answer rules of §4.2 for one output of an event: a permission event
// exits 0 with exactly one JSON object and a newline that Cursor's output schema accepts, or
// exits 2 with the fail-closed message and nothing on standard output; every other event
// writes nothing. It returns the permission of the answer ("" for none).
func checkSchema(t *testing.T, event string, out Output) string {
	t.Helper()
	if !slices.Contains(permissionEvents(), event) {
		if len(out.Stdout) != 0 || (out.ExitCode != 0 && out.ExitCode != 2) {
			t.Fatalf("%s: stdout %q, exit %d", event, out.Stdout, out.ExitCode)
		}
		return ""
	}
	if out.ExitCode != 0 {
		if out.ExitCode != 2 || len(out.Stdout) != 0 || string(out.Stderr) != FailClosedMessage+"\n" {
			t.Fatalf("%s: a non-zero exit must be the fail-closed answer: exit %d, stdout %q, stderr %q", event, out.ExitCode, out.Stdout, out.Stderr)
		}
		return ""
	}
	if len(out.Stdout) == 0 || out.Stdout[len(out.Stdout)-1] != '\n' || bytes.Count(out.Stdout, []byte("\n")) != 1 || len(out.Stderr) != 0 {
		t.Fatalf("%s: exit 0 needs one JSON line and an empty stderr: stdout %q, stderr %q", event, out.Stdout, out.Stderr)
	}
	dec := json.NewDecoder(bytes.NewReader(out.Stdout))
	dec.DisallowUnknownFields()
	var answer struct {
		Permission   *string `json:"permission"`
		UserMessage  *string `json:"user_message"`
		AgentMessage *string `json:"agent_message"`
	}
	if err := dec.Decode(&answer); err != nil || dec.More() || answer.Permission == nil {
		t.Fatalf("%s: not one object of Cursor's schema: %q (%v)", event, out.Stdout, err)
	}
	permission := *answer.Permission
	allowed := []string{"allow", "deny"}
	if event == EventBeforeShell || event == EventBeforeMCP {
		allowed = append(allowed, "ask")
	}
	switch {
	case !slices.Contains(allowed, permission):
		t.Fatalf("%s: permission %q", event, permission)
	case permission == "allow" && string(out.Stdout) != `{"permission":"allow"}`+"\n":
		t.Fatalf("%s: an allow carries more than the permission: %q", event, out.Stdout)
	case permission != "allow" && answer.UserMessage == nil:
		t.Fatalf("%s: %s without user_message", event, permission)
	case event == EventBeforeReadFile && answer.AgentMessage != nil:
		t.Fatalf("beforeReadFile carries agent_message: %q", out.Stdout)
	case permission != "allow" && event != EventBeforeReadFile && answer.AgentMessage == nil:
		t.Fatalf("%s: %s without agent_message", event, permission)
	}
	return permission
}

// randomMessage returns a message that mixes text of the payload with quotes, escapes, control
// characters, HTML characters and bytes that are not UTF-8.
func randomMessage(r *rand.Rand, payload []byte) string {
	parts := []string{"Secruna Guard: ", `"`, `\`, "\n", "\x00", "<a&b>", " ", "\xff\xfe", "—", "d_7K2M4Q"}
	var b []byte
	for range r.IntN(8) {
		if len(payload) > 0 && r.IntN(3) == 0 {
			i := r.IntN(len(payload))
			b = append(b, payload[i:min(len(payload), i+r.IntN(64))]...)
			continue
		}
		b = append(b, parts[r.IntN(len(parts))]...)
	}
	return string(b)
}

// TestPermissionEventsAlwaysAnswerJSON: for every payload of the Cursor corpus and random
// decisions (outcome and message), each of the four permission events prints exactly one JSON
// object that matches Cursor's schema and never empty output; the only exception is the
// fail-closed answer, exit 2 with the message on standard error (guard-runtime §22 row 3,
// §4 general rule 3). An allowing outcome is {"permission":"allow"} in every mode.
func TestPermissionEventsAlwaysAnswerJSON(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(246, 3)) //nolint:gosec // G404: a seeded generator makes the test repeatable
	outcomes := allOutcomes()
	runs := 0
	payloads := corpus(t)
	for _, name := range sortedKeys(payloads) {
		payload := payloads[name]
		event := eventOf(name)
		for range 20 {
			outcome := outcomes[r.IntN(len(outcomes))]
			if r.IntN(10) == 0 {
				outcome = Outcome(randomMessage(r, payload))
			}
			for _, ev := range permissionEvents() {
				out := Render(ev, outcome, randomMessage(r, payload))
				permission := checkSchema(t, ev, out)
				allowing := slices.Contains([]Outcome{NoObjection, PreApprove, AllowByGrant, FailOpen}, outcome)
				if allowing != (permission == "allow") {
					t.Fatalf("%s %s: outcome %q answered %q", name, ev, outcome, out.Stdout)
				}
				if outcome == AskNative && ev != EventBeforeShell && ev != EventBeforeMCP && permission != "deny" {
					t.Fatalf("%s: ask_native on %s must deny, got %q", name, ev, out.Stdout)
				}
				runs++
			}
		}
		if _, err := Decode(event, bytes.NewReader(payload)); err != nil {
			// The hook answers a payload it cannot use with fail_closed.
			checkSchema(t, event, Render(event, FailClosed, ""))
		}
	}
	t.Logf("%d answers checked", runs)
}

// TestOtherEventsWriteNothing: post-execution and lifecycle events never write output and
// always exit 0 (§4 general rule 1); an unknown event fails closed unless it fails open.
func TestOtherEventsWriteNothing(t *testing.T) {
	t.Parallel()
	for _, event := range []string{EventPostToolUse, EventPostToolUseFailure, EventSessionStart} {
		for _, outcome := range allOutcomes() {
			if out := Render(event, outcome, "m"); len(out.Stdout)+len(out.Stderr) != 0 || out.ExitCode != 0 {
				t.Errorf("%s %s: %+v", event, outcome, out)
			}
		}
	}
	for _, outcome := range allOutcomes() {
		out := Render("beforeSubmitPrompt", outcome, "m")
		if outcome == FailOpen {
			if out.ExitCode != 0 || len(out.Stdout) != 0 {
				t.Errorf("unknown event, fail_open: %+v", out)
			}
			continue
		}
		if out.ExitCode != 2 || len(out.Stdout) != 0 {
			t.Errorf("unknown event, %s: %+v; want fail-closed", outcome, out)
		}
	}
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
