// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

const approverRule = "user/push-to-main-needs-lead"

// approverRequest is an enforced approver-routed Ask of an enrolled device.
func approverRequest(session, onUnreachable string) Request {
	return Request{
		Decision: "ask", Mode: "enforce", Route: "approvers:payments-leads", RuleID: approverRule, Reason: "Push to a protected branch.",
		ActionFingerprint: "sha256:3e1f9a7b5c3d1e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f", SessionMode: session,
		Client: "claude-code", Surface: "cli", ClientVersion: "2.1.328", Event: "PreToolUse", PermissionMode: "default",
		EventID: "evt_1", Enrolled: true, TimeoutS: 1800, OnUnreachable: onUnreachable,
		Started: time.Date(2026, 11, 22, 14, 31, 0, 0, time.UTC),
	}
}

// answering is an ApprovalFunc that returns a and records the query it was given.
func answering(a ApprovalAnswer, got *ApprovalQuery) ApprovalFunc {
	return func(_ context.Context, q ApprovalQuery) ApprovalAnswer {
		if got != nil {
			*got = q
		}
		return a
	}
}

// TestApproverOutcomes maps every answer of the approvals client to the outcome, resolution and
// exact message of guard-runtime §3.1 and §3.2.
func TestApproverOutcomes(t *testing.T) {
	expires := time.Date(2026, 11, 22, 15, 1, 5, 0, time.UTC)
	cases := []struct {
		answer ApprovalAnswer
		want   Result
	}{
		{ApprovalAnswer{State: ApprovalAllowed, RequestID: "r_9QX4KM"}, Result{Outcome: AllowByGrant, Enforced: true, Resolution: ResolutionApproverApproved}},
		{ApprovalAnswer{State: ApprovalDenied, RequestID: "r_9QX4KM", Comment: "Not before the release review."}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionApproverDenied,
			Message: `Secruna Guard: DENIED by an approver (request r_9QX4KM): "Not before the release review." Do not retry.`,
		}},
		{ApprovalAnswer{State: ApprovalExpired, RequestID: "r_9QX4KM"}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionExpired,
			Message: "Secruna Guard: DENIED — no approver answered within 30 minutes (request r_9QX4KM).",
		}},
		{ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4KM"}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionLapsed,
			Message: "Secruna Guard: DENIED — the approval for request r_9QX4KM was not used within its validity. Ask the user whether to request it again.",
		}},
		{ApprovalAnswer{State: ApprovalWaiting, RequestID: "r_9QX4KM", ExpiresAt: expires}, Result{
			Outcome: DenyWaiting, Enforced: true, Resolution: ResolutionHoldElapsed,
			Message: "Secruna Guard: WAITING FOR APPROVAL — request r_9QX4KM was sent to payments-leads and expires at 15:01 UTC. Do not retry before the user confirms it was approved; then retry the same command once.",
		}},
		{ApprovalAnswer{State: ApprovalUnreachable}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionUnreachableDenied,
			Message: "Secruna Guard: DENIED — the approvers are unreachable at the moment (rule " + approverRule + "). Tell the user; do not retry.",
		}},
		{ApprovalAnswer{State: ApprovalRevoked}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionUnreachableDenied,
			Message: "Secruna Guard: DENIED — this device's enrolment was revoked, so approvals are unavailable (rule " + approverRule + "). Tell the user.",
		}},
		{ApprovalAnswer{State: ApprovalOutdated}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionUnreachableDenied,
			Message: "Secruna Guard: DENIED — this secruna version is below the organisation's minimum, so approvals are unavailable (rule " + approverRule + "). Tell the user to update secruna.",
		}},
		{ApprovalAnswer{State: ApprovalEmergency, Until: time.Date(2026, 11, 22, 18, 0, 0, 0, time.UTC)}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionNone,
			Message: "Secruna Guard: BLOCKED — approvals are suspended by your organisation until 18:00 UTC (rule " + approverRule + "). Do not retry.",
		}},
		{ApprovalAnswer{State: ApprovalEmergency}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionNone,
			Message: "Secruna Guard: BLOCKED — approvals are suspended by your organisation (rule " + approverRule + "). Do not retry.",
		}},
		{ApprovalAnswer{State: ApprovalRefused}, Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionUnreachableDenied,
			Message: "Secruna Guard: DENIED — the approvers are unreachable at the moment (rule " + approverRule + "). Tell the user; do not retry.",
		}},
		{ApprovalAnswer{State: "something new"}, Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: failClosedText}},
	}
	for _, tc := range cases {
		t.Run(tc.answer.State+tc.answer.Until.Format("1504"), func(t *testing.T) {
			var q ApprovalQuery
			var extended time.Duration
			r := Resolver{Grants: &fakeGrants{dID: testDID}, Approvals: answering(tc.answer, &q), Extend: func(d time.Duration) { extended = d }}
			got := r.Resolve(t.Context(), approverRequest("interactive", "deny"))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("result (-want +got):\n%s", diff)
			}
			if q.Group != "payments-leads" || q.RuleID != approverRule || q.HoldS != DefaultHold || len(q.Key) != 32 || q.Fingerprint == "" || q.PermissionMode != "default" {
				t.Errorf("query: %+v", q)
			}
			if extended != (DefaultHold+5)*time.Second {
				t.Errorf("deadline extended to %v, want hold_s + 5 s", extended)
			}
		})
	}
}

// TestApproverQueryBinding: the query the hook sends is bound to the action's own fingerprint and
// the deciding rule, and its key is K = hex(sha256(F "\n" R))[:32] computed here independently
// (§4.4, conventions §4.2). Neither member may be replaced, dropped or shared between actions.
func TestApproverQueryBinding(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 5)) //nolint:gosec // G404: a fixed seed makes the property test reproducible; nothing here is a secret.
	keys := map[string]string{}
	for i := range 64 {
		req := approverRequest("interactive", "deny")
		if i > 0 {
			sum := sha256.Sum256(fmt.Appendf(nil, "action-%d", rng.IntN(16)))
			req.ActionFingerprint = "sha256:" + hex.EncodeToString(sum[:])
			req.RuleID = fmt.Sprintf("user/rule-%d", rng.IntN(4))
		}
		var q ApprovalQuery
		r := Resolver{Grants: &fakeGrants{dID: testDID}, Approvals: answering(ApprovalAnswer{State: ApprovalDenied}, &q)}
		r.Resolve(t.Context(), req)
		k := sha256.Sum256([]byte(req.ActionFingerprint + "\n" + req.RuleID))
		if want := hex.EncodeToString(k[:])[:32]; q.Key != want {
			t.Fatalf("case %d: key %q, want %q", i, q.Key, want)
		}
		if q.Fingerprint != req.ActionFingerprint || q.RuleID != req.RuleID {
			t.Fatalf("case %d: query bound to %q/%q, want %q/%q", i, q.Fingerprint, q.RuleID, req.ActionFingerprint, req.RuleID)
		}
		pair := req.ActionFingerprint + "\n" + req.RuleID
		if prev, ok := keys[q.Key]; ok && prev != pair {
			t.Fatalf("case %d: key %q shared by %q and %q", i, q.Key, prev, pair)
		}
		keys[q.Key] = pair
	}
}

// TestApproverUnreachable is step 3.6 of §4.4: on_unreachable deny, and ask_self only in an
// interactive session, through the local grant and never the native prompt.
func TestApproverUnreachable(t *testing.T) {
	cases := []struct {
		name, session, onUnreachable string
		approvals                    ApprovalFunc
		want                         Outcome
		resolution                   Resolution
	}{
		{"deny", "interactive", "deny", answering(ApprovalAnswer{State: ApprovalUnreachable}, nil), Deny, ResolutionUnreachableDenied},
		{"no client", "interactive", "deny", nil, Deny, ResolutionUnreachableDenied},
		{"ask_self interactive", "interactive", "ask_self", answering(ApprovalAnswer{State: ApprovalUnreachable}, nil), DenyGrantNeeded, ResolutionUnreachableAskSelf},
		{"ask_self unattended", "unattended", "ask_self", answering(ApprovalAnswer{State: ApprovalUnreachable}, nil), Deny, ResolutionUnreachableDenied},
		{"ask_self unknown session", "", "ask_self", answering(ApprovalAnswer{State: ApprovalUnreachable}, nil), Deny, ResolutionUnreachableDenied},
		{"unknown on_unreachable", "interactive", "allow", answering(ApprovalAnswer{State: ApprovalUnreachable}, nil), Deny, ResolutionUnreachableDenied},
		// Control was reached and refused: never the requester's own grant (step 3.6 is "no successful response").
		{"refused, ask_self interactive", "interactive", "ask_self", answering(ApprovalAnswer{State: ApprovalRefused}, nil), Deny, ResolutionUnreachableDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: DefaultNativePrompt(), Approvals: tc.approvals}
			got := r.Resolve(t.Context(), approverRequest(tc.session, tc.onUnreachable))
			if got.Outcome != tc.want || got.Resolution != tc.resolution {
				t.Errorf("got %s (%s), want %s (%s)", got.Outcome, got.Resolution, tc.want, tc.resolution)
			}
		})
	}
}

// TestApproverAskSelfRecordsTheRoute: a grant that answers an unreachable approver route keeps the
// resolution unreachable_ask_self (§4.4 step 3.6), so the record never reads as an ordinary local
// grant, and a failure of the grant store stays an internal error.
func TestApproverAskSelfRecordsTheRoute(t *testing.T) {
	req := approverRequest("interactive", "ask_self")
	key := grantKeyOf(req.ActionFingerprint, req.RuleID)
	cases := []struct {
		name       string
		grants     GrantStore
		outcome    Outcome
		resolution Resolution
		decisionID string
	}{
		{"no grant", &fakeGrants{dID: testDID}, DenyGrantNeeded, ResolutionUnreachableAskSelf, testDID},
		{"grant", &fakeGrants{granted: map[string]GrantRef{key: {Key: key, Fingerprint: req.ActionFingerprint, RuleID: req.RuleID}}}, AllowByGrant, ResolutionUnreachableAskSelf, ""},
		{"no store", nil, FailClosed, ResolutionInternalError, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Resolver{Grants: tc.grants, Approvals: answering(ApprovalAnswer{State: ApprovalUnreachable}, nil)}
			got := r.Resolve(t.Context(), req)
			if got.Outcome != tc.outcome || got.Resolution != tc.resolution || got.DecisionID != tc.decisionID {
				t.Errorf("got %+v, want %s (%s) with decision id %q", got, tc.outcome, tc.resolution, tc.decisionID)
			}
			if !slices.Contains(OutcomeResolutions(got.Outcome), got.Resolution) {
				t.Errorf("resolution %s is not in the §3.1 row of %s", got.Resolution, got.Outcome)
			}
		})
	}
}

// TestApproverNeverNative: no answer, session, on_unreachable or client mode gives an approver
// route the requester's own native prompt (§4.4 interpretation; FR-4.6).
func TestApproverNeverNative(t *testing.T) {
	states := []string{ApprovalAllowed, ApprovalDenied, ApprovalExpired, ApprovalLapsed, ApprovalWaiting, ApprovalUnreachable, ApprovalRevoked, ApprovalOutdated, ApprovalEmergency, ApprovalRefused, ""}
	rows := []NativePromptRow{{Client: "claude-code", Surface: "any", Versions: "any", Event: "PreToolUse", PermissionModes: []string{"any"}}}
	rng := rand.New(rand.NewPCG(3, 5)) //nolint:gosec // G404: a fixed seed makes the property test reproducible; nothing here is a secret.
	for i := range 500 {
		req := approverRequest([]string{"interactive", "unattended", ""}[rng.IntN(3)], []string{"deny", "ask_self", ""}[rng.IntN(3)])
		req.Enrolled = rng.IntN(4) != 0
		req.OnErrorAllow = rng.IntN(2) == 0
		state := states[rng.IntN(len(states))]
		got := (Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: rows, Approvals: answering(ApprovalAnswer{State: state}, nil)}).Resolve(context.Background(), req)
		if got.Outcome == AskNative {
			t.Fatalf("case %d: approver route resolved to the native prompt: state %q, request %+v", i, state, req)
		}
	}
}
