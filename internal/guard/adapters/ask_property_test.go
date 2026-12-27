// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package adapters holds the cross-adapter property of policy-language B.14 row 10; the
// adapters themselves are the packages below this directory.
package adapters

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
)

// checksFlag carries the name of pgregory.net/rapid's flag, which is not a dependency of the
// module (as in pkg/classify); check i draws from a generator seeded with i.
const checksFlag = "rapid.checks"

func TestMain(m *testing.M) {
	flag.Int(checksFlag, 2000, "number of generated cases per property")
	m.Run()
}

func checks(t *testing.T) int {
	t.Helper()
	n, ok := flag.Lookup(checksFlag).Value.(flag.Getter).Get().(int)
	if !ok || n < 1 {
		t.Fatalf("-%s must be a positive integer", checksFlag)
	}
	return n
}

func pick[T any](r *rand.Rand, list ...T) T { return list[r.IntN(len(list))] }

// askDomain is every event of each adapter, one it does not register, and every outcome with
// an empty and an unknown one.
func askDomain() (cursorEvents, codexEvents, outcomes []string) {
	cursorEvents = []string{
		cursor.EventPreToolUse, cursor.EventBeforeShell, cursor.EventBeforeMCP, cursor.EventBeforeReadFile,
		cursor.EventPostToolUse, cursor.EventPostToolUseFailure, cursor.EventSessionStart, "beforeSubmitPrompt",
	}
	codexEvents = []string{codex.EventPreToolUse, codex.EventPostToolUse, codex.EventSessionStart, "Stop"}
	outcomes = []string{
		"no_objection", "pre_approve", "ask_native", "deny_grant_needed", "allow_by_grant", "deny_waiting",
		"deny", "fail_closed", "fail_open", "", "ask",
	}
	return cursorEvents, codexEvents, outcomes
}

// randomMessage is a §3.2-like text, sometimes carrying JSON that names ask, quotes and
// characters that need escaping.
func randomMessage(r *rand.Rand) string {
	return pick(r, "", "Secruna Guard: This command changes shared or remote state (rule default/shell.publish).",
		`Secruna Guard: "permission":"ask" "permissionDecision":"ask"`, "ask", "<ask> &   \\ \"", "Secruna Guard: BLOCKED — x (rule user/r).")
}

// askingEvent reports whether Cursor enforces ask on the event (guard-runtime §4.2); Codex has
// no such event (§4.3).
func askingEvent(client, event string) bool {
	return client == cursor.Client && (event == cursor.EventBeforeShell || event == cursor.EventBeforeMCP)
}

// reply is what a renderer of either client wrote and its exit code.
type reply struct {
	stdout []byte
	code   int
}

func cursorReply(o cursor.Output) reply { return reply{o.Stdout, o.ExitCode} }

func codexReply(o codex.Output) reply { return reply{o.Stdout, o.ExitCode} }

// permissionEvent reports whether the client waits for the hook's decision on the event.
func permissionEvent(client, event string) bool {
	if client == codex.Client {
		return event == codex.EventPreToolUse
	}
	return askingEvent(client, event) || event == cursor.EventPreToolUse || event == cursor.EventBeforeReadFile
}

// lets reports whether an outcome lets the call run; every other one, known or not, stops it
// or asks the user (guard-runtime §3.1).
func lets(outcome string) bool {
	return slices.Contains([]string{"no_objection", "pre_approve", "allow_by_grant", "fail_open"}, outcome)
}

// askProblems is the property for one answer: its decision is ask only on an event that
// enforces it, for the outcome ask_native; and on a permission event every outcome that does not
// let the call run is a deny or exit code 2, so an Ask is never dropped or answered with allow.
func askProblems(client, event, outcome string, got reply) []string {
	var out struct {
		Permission string `json:"permission"`
		Specific   struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if len(got.stdout) > 0 {
		if err := json.Unmarshal(got.stdout, &out); err != nil {
			return []string{fmt.Sprintf("%s %s %q: the answer is not one JSON object: %v", client, event, outcome, err)}
		}
	}
	decision := out.Permission
	if client == codex.Client {
		decision = out.Specific.Decision
	}
	mayAsk := askingEvent(client, event) && outcome == string(cursor.AskNative)
	asked := out.Permission == "ask" || out.Specific.Decision == "ask"
	switch {
	case asked && !mayAsk:
		return []string{fmt.Sprintf("%s %s %q: the answer asks: %s", client, event, outcome, got.stdout)}
	case permissionEvent(client, event) && !lets(outcome) && !asked && decision != "deny" && got.code != 2:
		return []string{fmt.Sprintf("%s %s %q: the call is not refused: exit %d, %q", client, event, outcome, got.code, got.stdout)}
	}
	return nil
}

// TestAskProperty is policy-language B.14 row 10 (FR-3.10): an Ask on Cursor preToolUse and
// beforeReadFile and on every Codex event never becomes ask in the hook's answer, for every
// outcome and message, through Render and through Cursor's first-event rule (Run) with random
// recorded decisions and verdicts. Every Cursor and Codex event is checked; ask appears only on
// beforeShellExecution and beforeMCPExecution for ask_native. Nor does it become an allow: an
// outcome that does not let the call run is refused on every permission event. This is the
// renderers' half of the property; TestAskResolutionProperty of internal/guard/hook proves the
// other half through Ask resolution, including the Claude Code registration that Cursor imports.
func TestAskProperty(t *testing.T) {
	cursorEvents, codexEvents, outcomes := askDomain()
	seen := map[string]bool{}
	for i := range checks(t) {
		r := rand.New(rand.NewPCG(uint64(i), 0xa5c)) //nolint:gosec // G404: deterministic test generator, not a secret
		outcome, message := pick(r, outcomes...), randomMessage(r)

		event := pick(r, codexEvents...)
		for _, p := range askProblems(codex.Client, event, outcome, codexReply(codex.Render(event, codex.Outcome(outcome), message))) {
			t.Errorf("check %d: %s", i, p)
		}
		seen[codex.Client+"/"+event] = true

		event = pick(r, cursorEvents...)
		for _, p := range askProblems(cursor.Client, event, outcome, cursorReply(cursor.Render(event, cursor.Outcome(outcome), message))) {
			t.Errorf("check %d: %s", i, p)
		}
		seen[cursor.Client+"/"+event] = true

		// The first-event rule: a recorded decision or a fresh verdict, resolved to any outcome.
		var found *cursor.Record
		if r.IntN(2) == 0 {
			found = &cursor.Record{Outcome: cursor.Outcome(pick(r, outcomes...)), Deferred: r.IntN(4) == 0}
		}
		resolved, decided := pick(r, outcomes...), false
		turn := cursor.Run(cursor.Call{
			Event: event, Found: found, CanDefer: r.IntN(2) == 0, Followed: r.IntN(2) == 0,
			Evaluate: func() cursor.Verdict {
				return cursor.Verdict{Decision: pick(r, "auto", "ask", "blocked"), Route: pick(r, "self", "approvers:leads")}
			},
			Resolve: func(cursor.Verdict) cursor.Resolved {
				decided = true
				return cursor.Resolved{Outcome: cursor.Outcome(resolved), Message: message}
			},
			Replay: func(cursor.Record) string { return message },
		})
		effective := resolved
		switch replayed := found != nil && !found.Deferred; {
		case replayed && found.Outcome == cursor.AskNative && !askingEvent(cursor.Client, event):
			effective = "no_objection" // the event that asked enforces the prompt (§4.2)
		case replayed:
			effective = string(found.Outcome)
		case !decided:
			effective = "no_objection" // deferred to the specific event, which decides again
			if event != cursor.EventPreToolUse || turn.Log || turn.Save == nil || !turn.Save.Deferred {
				t.Errorf("check %d (Run): %s: undecided without a deferral: %+v", i, event, turn)
			}
		}
		for _, p := range askProblems(cursor.Client, event, effective, cursorReply(turn.Output)) {
			t.Errorf("check %d (Run): %s", i, p)
		}
	}
	for _, event := range append(append([]string{}, cursorEvents...), codexEvents...) {
		if !seen[cursor.Client+"/"+event] && !seen[codex.Client+"/"+event] {
			t.Errorf("event %s was never checked", event)
		}
	}
}

// TestAskPropertyNegativeControl is the test of the test: a renderer that answers ask on Cursor
// preToolUse or beforeReadFile, or on Codex, is caught, and so is one that answers an Ask there
// with allow or with nothing; the asks that Cursor enforces and the outcomes that let the call
// run are not reported.
func TestAskPropertyNegativeControl(t *testing.T) {
	const codexAnswer = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":%q}}`
	broken := []struct{ client, event, outcome, stdout string }{
		{cursor.Client, cursor.EventPreToolUse, "ask_native", `{"permission":"ask","user_message":"x"}`},
		{cursor.Client, cursor.EventBeforeReadFile, "ask_native", `{"permission":"ask","user_message":"x"}`},
		{codex.Client, codex.EventPreToolUse, "ask_native", fmt.Sprintf(codexAnswer, "ask")},
		{cursor.Client, cursor.EventBeforeShell, "ask_native", `not json`},
		{cursor.Client, cursor.EventBeforeShell, "deny", `{"permission":"ask"}`},
		{cursor.Client, cursor.EventPreToolUse, "ask_native", `{"permission":"allow"}`},
		{cursor.Client, cursor.EventPreToolUse, "ask_native", ""},
		{cursor.Client, cursor.EventBeforeReadFile, "ask_native", `{"permission":"allow"}`},
		{cursor.Client, cursor.EventBeforeReadFile, "deny_grant_needed", ""},
		{cursor.Client, cursor.EventBeforeShell, "ask_native", `{"permission":"allow"}`},
		{cursor.Client, cursor.EventBeforeMCP, "deny_waiting", `{"permission":"allow"}`},
		{codex.Client, codex.EventPreToolUse, "ask_native", ""},
		{codex.Client, codex.EventPreToolUse, "ask_native", fmt.Sprintf(codexAnswer, "allow")},
		{codex.Client, codex.EventPreToolUse, "ask_native", `{"permission":"deny"}`}, // Cursor's format
		{codex.Client, codex.EventPreToolUse, "deny_grant_needed", ""},
	}
	for _, b := range broken {
		if len(askProblems(b.client, b.event, b.outcome, reply{stdout: []byte(b.stdout)})) == 0 {
			t.Errorf("%s %s %s: broken answer %q not caught", b.client, b.event, b.outcome, b.stdout)
		}
	}
	for _, event := range []string{cursor.EventBeforeShell, cursor.EventBeforeMCP} {
		if p := askProblems(cursor.Client, event, "ask_native", cursorReply(cursor.Render(event, cursor.AskNative, "m"))); len(p) != 0 {
			t.Errorf("an enforced Cursor ask was reported: %q", p)
		}
	}
	for _, outcome := range []string{"no_objection", "allow_by_grant"} {
		if p := askProblems(codex.Client, codex.EventPreToolUse, outcome, reply{}); len(p) != 0 {
			t.Errorf("a Codex call that may run was reported: %q", p)
		}
	}
}
