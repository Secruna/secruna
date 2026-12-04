// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"bytes"
	"encoding/json"
)

// Outcome is an outcome of guard-runtime §3.1.
type Outcome string

// The outcomes of guard-runtime §3.1.
const (
	NoObjection     Outcome = "no_objection"
	PreApprove      Outcome = "pre_approve"
	AskNative       Outcome = "ask_native"
	DenyGrantNeeded Outcome = "deny_grant_needed"
	AllowByGrant    Outcome = "allow_by_grant"
	DenyWaiting     Outcome = "deny_waiting"
	Deny            Outcome = "deny"
	FailClosed      Outcome = "fail_closed"
	FailOpen        Outcome = "fail_open"
)

// FailClosedMessage is the text of the fail-closed outcome (guard-runtime §3.2), written to
// standard error with exit code 2.
const FailClosedMessage = `Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".`

// Output is what the hook writes and the code it exits with.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// answer is the PreToolUse output of Codex (guard-runtime §4.3). It has no member for
// rewritten input (§4 general rule 2), and its decision is only ever "deny".
type answer struct {
	Specific struct {
		Event    string `json:"hookEventName"`
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

// Render returns the output for an outcome of an event, as the table of guard-runtime §4.3
// states it. Codex has no native Ask in hooks ("ask" marks the hook failed and the call
// continues), so no output ever holds permissionDecision "ask":
//
//   - PreToolUse: no output and exit 0 for no_objection, pre_approve, allow_by_grant and
//     fail_open; a JSON deny with message as the reason for deny, deny_grant_needed and
//     deny_waiting, and for ask_native, which the hook's Ask resolution never gives for Codex
//     (it resolves to the local grant, whose deny message the hook builds).
//   - PostToolUse and SessionStart: no output and exit 0, whatever the outcome (§4 rule 1).
//   - fail_closed, an unknown outcome, and every outcome but fail_open of an unknown event:
//     exit 2 with FailClosedMessage on standard error and nothing on standard output.
func Render(event string, outcome Outcome, message string) Output {
	closed := Output{Stderr: []byte(FailClosedMessage + "\n"), ExitCode: 2}
	switch event {
	case EventPostToolUse, EventSessionStart:
		return Output{}
	case EventPreToolUse:
	default:
		if outcome == FailOpen {
			return Output{}
		}
		return closed
	}

	switch outcome {
	case NoObjection, PreApprove, AllowByGrant, FailOpen:
		return Output{}
	case Deny, DenyGrantNeeded, DenyWaiting, AskNative:
	case FailClosed:
		return closed
	default:
		return closed
	}
	var out answer
	out.Specific.Event, out.Specific.Decision, out.Specific.Reason = EventPreToolUse, "deny", message

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return closed
	}
	return Output{Stdout: buf.Bytes()}
}
