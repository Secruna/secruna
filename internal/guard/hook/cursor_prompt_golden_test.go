// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// The Cursor versions that the preconditions of the golden files name. No shipped capability row
// lists them, because no client run observed Cursor's prompt or co-firing.
const cursorGoldenVersions = ">=3.21.0, <3.22.0"

// cursorPromptRequest runs the payload of a hook-io file through the pipeline, in the home the
// binary run gives it, and returns the request that the pipeline built for the Ask resolution.
func cursorPromptRequest(t *testing.T, name string) (hookIOFile, *hookIOHome, Request) {
	t.Helper()
	f, c := readHookIO(t, name), hookIOCases()[name]
	h := newHookIOHome(t, "", c)
	var requests []Request
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.1.0", now: goldenStart,
		newID:     func() string { return fmt.Sprintf("evt_%026d", 1) },
		resolving: func(_ schema.Decision, r Request) { requests = append(requests, r) },
	}
	runPipeline(t.Context(), Invocation{Client: f.Client, Event: f.Event, Home: h.home}, bytes.NewReader(h.payload(f.Stdin, c.stdin)), in)
	if len(requests) != 1 {
		t.Fatalf("%s: %d requests, want 1", name, len(requests))
	}
	return f, h, requests[0]
}

// TestCursorNativePromptGolden compares the two Cursor ask_native files byte for byte in process:
// the decision, rule and reason are the pipeline's, and only the capability row is the test's.
// TestHookIOAll cannot compare them, because the binary has no such row (ownerUnobservedCursor).
func TestCursorNativePromptGolden(t *testing.T) {
	for _, name := range []string{
		"cursor-beforeMCPExecution-ask_native.json",
		"cursor-beforeShellExecution-ask_native.json",
	} {
		t.Run(name, func(t *testing.T) {
			f, h, req := cursorPromptRequest(t, name)
			row := NativePromptRow{Client: f.Client, Surface: "any", Versions: cursorGoldenVersions, Event: f.Event, PermissionModes: []string{"any"}}
			resolve := func(row NativePromptRow, req Request) []string {
				r := Resolver{
					Grants:       newLocalGrants(h.home, goldenStart, action.Action{}, "", new([]grantEvent)),
					NativePrompt: askingRows([]NativePromptRow{row}, req.Client, req.Event),
				}
				out := renderResult(f.Client, f.Event, r.Resolve(t.Context(), req))
				return compareAnswer(expected(f), hookIOAnswer{out.stdout, out.stderr, out.code})
			}
			for _, p := range resolve(row, req) {
				t.Error(p)
			}

			// Negative controls: a row of other versions, and a request of another rule or session.
			other := row
			other.Versions = ">=3.22.0"
			if len(resolve(other, req)) == 0 {
				t.Error("an unlisted version passed the golden comparison")
			}
			for label, change := range map[string]func(*Request){
				"rule":       func(r *Request) { r.RuleID = "user/other" },
				"reason":     func(r *Request) { r.Reason = "Another reason." },
				"unattended": func(r *Request) { r.SessionMode = string(ModeUnattended) },
			} {
				broken := req
				change(&broken)
				if len(resolve(row, broken)) == 0 {
					t.Errorf("a request with another %s passed the golden comparison", label)
				}
			}
		})
	}
}

// TestCursorDeferralGolden compares the Cursor deferral file byte for byte in process: the
// decision and route are the pipeline's, and only the co-firing row, the native install and
// its registered events are the test's. A deferral logs nothing, resolves nothing and stores a deferred record.
func TestCursorDeferralGolden(t *testing.T) {
	f, _, req := cursorPromptRequest(t, "cursor-preToolUse-deferred.json")
	run := func(versions string, req Request) (cursor.Turn, bool) {
		rows := []cursor.CofiringRow{{
			Surface: "any", Versions: versions, ToolKind: "shell",
			SpecificEvent: cursor.EventBeforeShell, Order: cursor.OrderPreToolUseFirst,
		}}
		resolved := false
		turn := cursor.Run(cursor.Call{
			Event:    f.Event,
			CanDefer: cursor.Deferrable(rows, true, "", req.ClientVersion, req.Kind),
			Followed: true,
			Evaluate: func() cursor.Verdict { return cursor.Verdict{Decision: req.Decision, Route: req.Route} },
			Resolve: func(cursor.Verdict) cursor.Resolved {
				resolved = true
				return cursor.Resolved{Outcome: cursor.Deny, RuleID: req.RuleID, Message: req.Reason}
			},
		})
		return turn, resolved
	}
	compare := func(turn cursor.Turn) []string {
		o := turn.Output
		return compareAnswer(expected(f), hookIOAnswer{string(o.Stdout), string(o.Stderr), o.ExitCode})
	}

	turn, resolved := run(cursorGoldenVersions, req)
	for _, p := range compare(turn) {
		t.Error(p)
	}
	if resolved || turn.Log || turn.Save == nil || !turn.Save.Deferred {
		t.Errorf("deferral: resolved %v, log %v, record %+v; want only a deferred record", resolved, turn.Log, turn.Save)
	}

	// Negative controls: a row of other versions, and decisions that are never deferred.
	if turn, _ := run(">=3.22.0", req); len(compare(turn)) == 0 {
		t.Error("an unlisted version passed the golden comparison")
	}
	blocked, approvers := req, req
	blocked.Decision, approvers.Route = "blocked", "approvers:payments-leads"
	for label, broken := range map[string]Request{"blocked": blocked, "approver-routed": approvers} {
		if turn, _ := run(cursorGoldenVersions, broken); len(compare(turn)) == 0 {
			t.Errorf("a deferred %s decision passed the golden comparison", label)
		}
	}
}
