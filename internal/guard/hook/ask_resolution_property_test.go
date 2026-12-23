// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
)

// askInvocation is the client and event a hook is invoked for and the client and event whose
// rules decide the Ask; they differ for a Claude Code registration imported by Cursor (§4.2 rule 6).
type askInvocation struct{ client, event, resolveClient, resolveEvent string }

// neverAsking are the invocations whose answer must never be ask (policy-language B.14 row 10).
func neverAsking() []askInvocation {
	return []askInvocation{
		{"cursor", "preToolUse", "cursor", "preToolUse"},
		{"cursor", "beforeReadFile", "cursor", "beforeReadFile"},
		{"codex", "PreToolUse", "codex", "PreToolUse"},
		{"claude-code", "PreToolUse", "cursor", "preToolUse"}, // imported by Cursor
	}
}

// everyRow is a native-prompt table that lists every client and event of inv for any surface,
// version and permission mode: the strongest table the capability data could ever hold.
func everyRow(inv []askInvocation) []NativePromptRow {
	var rows []NativePromptRow
	for _, i := range inv {
		rows = append(rows, NativePromptRow{Client: i.resolveClient, Surface: "any", Versions: "any", Event: i.resolveEvent, PermissionModes: []string{"any"}})
	}
	return rows
}

// answerAsks reports whether a rendered answer asks, in Cursor's or the hookSpecificOutput format.
func answerAsks(a answer) bool {
	var out struct {
		Permission string `json:"permission"`
		Specific   struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	return json.Unmarshal([]byte(a.stdout), &out) == nil && (out.Permission == "ask" || out.Specific.Decision == "ask")
}

// answerRefuses reports whether a rendered answer stops the call: a deny in either format, or
// exit code 2.
func answerRefuses(a answer) bool {
	var out struct {
		Permission string `json:"permission"`
		Specific   struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	return a.code == exitFailClosed ||
		(json.Unmarshal([]byte(a.stdout), &out) == nil && (out.Permission == "deny" || out.Specific.Decision == "deny"))
}

// mustRefuse reports whether an enforced Ask has nothing that lets the call run: no grant and no
// pause.
func mustRefuse(req Request, granted bool) bool {
	return req.Decision == "ask" && req.Mode == "enforce" && !req.Paused && !granted
}

// resolveAndRender resolves a random decision as the pipeline does, with the table rows narrowed
// by narrow, and renders it in the invocation's format. granted reports a grant in the store.
func resolveAndRender(r *rand.Rand, inv askInvocation, rows []NativePromptRow, narrow func([]NativePromptRow, string, string) []NativePromptRow) (req Request, got answer, granted bool) {
	grants := &fakeGrants{dID: testDID}
	if granted = r.IntN(4) == 0; granted {
		grants = withGrant()
	}
	req = Request{
		Decision: pickOne(r, "ask", "ask", "ask", "ask", "ask", "auto", "blocked"), Mode: pickOne(r, "enforce", "enforce", "enforce", "enforce", "observe", ""),
		Route: pickOne(r, "self", "self", "self", "self", "approvers:leads", ""), RuleID: testRule, Reason: "Generated reason.", ActionFingerprint: testFP,
		SessionMode: pickOne(r, "interactive", "interactive", "interactive", "unattended"), Client: inv.resolveClient, Surface: pickOne(r, "cli", "ide", ""),
		ClientVersion: pickOne(r, "1.0.0", "2.1.330", "2.1.330", ""), Event: inv.resolveEvent, PermissionMode: pickOne(r, "default", "plan", ""),
		EventID: "evt_1", Enrolled: r.IntN(4) == 0, Paused: r.IntN(8) == 0,
	}
	if r.IntN(4) == 0 {
		skip := true
		req.SkipNativePrompt = &skip
	}
	res := (Resolver{Grants: grants, NativePrompt: narrow(rows, inv.resolveClient, inv.resolveEvent)}).Resolve(context.Background(), req)
	return req, renderResult(inv.client, inv.event, res), granted
}

// TestAskResolutionProperty is policy-language B.14 row 10 (FR-3.10) through Ask resolution:
// random decisions, routes, modes, sessions, surfaces, versions, permission modes and grant
// states are resolved with the table the pipeline uses (askingRows), here of a table that lists
// every client and event, and rendered in the invocation's format. The answer never asks on
// Cursor preToolUse and beforeReadFile, on Codex, or for a Claude Code registration imported by
// Cursor, which is decided as Cursor preToolUse but rendered by the Claude Code adapter. An
// enforced Ask without a grant or a pause is refused there, so it does not become an allow either.
func TestAskResolutionProperty(t *testing.T) {
	inv := neverAsking()
	rows := everyRow(inv)
	refused := map[askInvocation]int{}
	for i := range checks(t) {
		r := rand.New(rand.NewPCG(uint64(i), 0xa5c2)) //nolint:gosec // G404: deterministic test generator, not a secret
		for _, in := range inv {
			req, got, granted := resolveAndRender(r, in, rows, askingRows)
			if answerAsks(got) {
				t.Errorf("check %d: %s %s (decided as %s %s) asks for %+v: %s", i, in.client, in.event, in.resolveClient, in.resolveEvent, req, got.stdout)
			}
			if !mustRefuse(req, granted) {
				continue
			}
			refused[in]++
			if !answerRefuses(got) {
				t.Errorf("check %d: %s %s (decided as %s %s) does not refuse the Ask %+v: %+v", i, in.client, in.event, in.resolveClient, in.resolveEvent, req, got)
			}
		}
	}
	for _, in := range inv {
		if refused[in] == 0 {
			t.Errorf("%s %s: no Ask had to be refused; the check proves nothing", in.client, in.event)
		}
	}
}

// TestAskResolutionPropertyNegativeControl is the test of the test: without askingRows, the
// same table makes the imported registration ask, so the property catches a pipeline that hands
// the whole table to the Resolver; and askingRows keeps the native prompt where the client
// enforces it, so the property is not met by dropping every row.
func TestAskResolutionPropertyNegativeControl(t *testing.T) {
	all := func(rows []NativePromptRow, _, _ string) []NativePromptRow { return rows }
	imported := neverAsking()[3]
	caught := 0
	for i := range 200 {
		r := rand.New(rand.NewPCG(uint64(i), 0xa5c2)) //nolint:gosec // G404: deterministic test generator, not a secret
		if _, got, _ := resolveAndRender(r, imported, everyRow([]askInvocation{imported}), all); answerAsks(got) {
			caught++
		}
	}
	if caught == 0 {
		t.Error("the unnarrowed table never made the imported registration ask: the property cannot fail")
	}
	for _, native := range []askInvocation{
		{"claude-code", "PreToolUse", "claude-code", "PreToolUse"},
		{"cursor", "beforeShellExecution", "cursor", "beforeShellExecution"},
		{"cursor", "beforeMCPExecution", "cursor", "beforeMCPExecution"},
	} {
		asked := false
		for i := range 200 {
			r := rand.New(rand.NewPCG(uint64(i), 0xa5c2)) //nolint:gosec // G404: deterministic test generator, not a secret
			if _, got, _ := resolveAndRender(r, native, everyRow([]askInvocation{native}), askingRows); answerAsks(got) {
				asked = true
				break
			}
		}
		if !asked {
			t.Errorf("%s %s: askingRows removed the native prompt where the client enforces it", native.client, native.event)
		}
	}
	if answerAsks(answer{stdout: `{"permission":"deny"}`}) || !answerAsks(answer{stdout: fmt.Sprintf(`{"hookSpecificOutput":{"permissionDecision":%q}}`, "ask")}) {
		t.Error("answerAsks misreads an answer")
	}
	for _, allowed := range []answer{{}, {stdout: `{"permission":"allow"}`}, {stdout: `{"permission":"ask"}`}, {stdout: "not json"}} {
		if answerRefuses(allowed) {
			t.Errorf("answerRefuses takes %+v for a refusal", allowed)
		}
	}
}
