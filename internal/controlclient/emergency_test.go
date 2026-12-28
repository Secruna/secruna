// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

// emergencyResolver wires the hook's resolver to the approvals client of a home whose membership
// was refreshed from a fake Control, and counts the approver-route calls.
func emergencyResolver(t *testing.T, home string, now time.Time) (*approvalControl, hook.Resolver, *int) {
	t.Helper()
	f, a := newApprovalControl(t)
	f.now, f.home = now, home
	a.Home, a.GuardVersion = home, "0.1.0"
	calls := 0
	return f, hook.Resolver{NativePrompt: hook.DefaultNativePrompt(), Approvals: func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
		calls++
		return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
	}}, &calls
}

func emergencyRequest(started time.Time) hook.Request {
	q := apQuery("/work/app", apRule, started)
	return hook.Request{Decision: "ask", Mode: "enforce", Route: "approvers:acme", RuleID: apRule, Reason: q.Reason, ActionFingerprint: q.Fingerprint, SessionMode: "interactive", Client: "claude-code", Surface: "cli", ClientVersion: "2.1.328", Event: "PreToolUse", PermissionMode: "default", EventID: q.EventID, Enrolled: true, TimeoutS: 1800, OnUnreachable: "ask_self", Started: started, Bind: q.Bind}
}

// TestEmergencyMembershipBlocksApproverAskLocally: after the membership refresh that carries
// settings.emergency_blocked_until, an approver-routed Ask is blocked on the device with the
// emergency message and Control is not asked; Auto and Blocked decisions are unchanged; once the
// clock passes the stated time the Ask is routed to the approvers again.
func TestEmergencyMembershipBlocksApproverAskLocally(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	until := now.Add(4 * time.Hour).UTC()
	m := payloadOf[bundle.Membership](t, []byte(vs["BV-04"].Envelope))
	m.Settings.EmergencyBlockedUntil = until.Format("2006-01-02T15:04:05.000Z")
	h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	if err := h.sync("timer", now, serveBoth(ok200(sealWith(t, kidPinned, bundle.MembershipPayloadType, m)), notModified())); err != nil {
		t.Fatal(err)
	}

	f, r, calls := emergencyResolver(t, h.home, now)
	req := emergencyRequest(now)
	got := r.Resolve(t.Context(), req)
	want := "Secruna Guard: BLOCKED — approvals are suspended by your organisation until " + until.Format("15:04") + " UTC (rule " + apRule + "). Do not retry."
	if got.Outcome != hook.Deny || got.Resolution != hook.ResolutionNone || got.Message != want || f.creates != 0 {
		t.Fatalf("during the switch: %+v, creates %d; want deny (none) %q without asking Control", got, f.creates, want)
	}
	for _, decision := range []string{"auto", "blocked"} {
		req.Decision = decision
		before := *calls
		got = r.Resolve(t.Context(), req)
		baseline := (hook.Resolver{}).Resolve(t.Context(), req)
		if got.Outcome != baseline.Outcome || got.Message != baseline.Message || *calls != before {
			t.Fatalf("%s changed: %+v baseline %+v", decision, got, baseline)
		}
	}

	f.advance(until.Sub(f.Now()) + time.Second)
	req = emergencyRequest(f.Now())
	got = r.Resolve(t.Context(), req)
	if f.creates != 1 || got.Outcome != hook.DenyWaiting {
		t.Fatalf("after the switch ended: %+v, creates %d; want the request routed to the approvers", got, f.creates)
	}
	t.Logf("switch on: %q, no request; auto and blocked unchanged; after %s: routed to approvers (%s, 1 request)", want, until.Format(time.RFC3339), got.Outcome)
}

// TestEmergencyServerRefusalThenExpiry: a device that has not yet refreshed its membership is
// refused by Control with 409 approval.emergency_blocked; the answer carries the end of the switch
// from next_available_at, so the message can state it. Once the clock passes that time, the next
// Ask with the stored record creates a request again and is routed to the approvers.
func TestEmergencyServerRefusalThenExpiry(t *testing.T) {
	f, a := newApprovalControl(t)
	until := f.Now().Add(4 * time.Hour).UTC()
	f.faults["create"] = &apFault{status: 409, body: map[string]any{"code": "approval.emergency_blocked", "next_available_at": until.Format(time.RFC3339Nano)}}
	got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now()))
	if got.State != ApprovalEmergency || !got.Until.Equal(until) || f.creates != 0 {
		t.Fatalf("server refusal: %+v, creates %d; want emergency until %s", got, f.creates, until)
	}
	delete(f.faults, "create")
	f.advance(until.Sub(f.Now()) + time.Second)
	got = a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now()))
	if f.creates != 1 || got.State != ApprovalWaiting {
		t.Fatalf("after the switch ended: %+v, creates %d; want the request routed to the approvers", got, f.creates)
	}
}

// TestEmergencyMalformedSettingRefuses: a held membership whose emergency time cannot be read
// refuses the approver route before any request is made; it never lets the Ask through.
func TestEmergencyMalformedSettingRefuses(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	m := payloadOf[bundle.Membership](t, []byte(vs["BV-04"].Envelope))
	for _, value := range []string{"18:00", "2026-11-22 18:00:00", "not a time"} {
		m.Settings.EmergencyBlockedUntil = value
		h := newSyncHome(t, v.KeySet, sealWith(t, kidPinned, bundle.MembershipPayloadType, m), v.Envelope, "")
		f, a := newApprovalControl(t)
		f.home, a.Home, a.GuardVersion = h.home, h.home, "0.1.0"
		if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart())); got.State != ApprovalRefused || f.creates != 0 {
			t.Fatalf("%q: %+v, creates %d", value, got, f.creates)
		}
	}
}

// TestEmergencyAppliesWithoutGuardVersion: the held membership is read whether or not the client states its Guard
// version, so a client built without one neither passes the emergency switch nor the minimum version.
func TestEmergencyAppliesWithoutGuardVersion(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	until := now.Add(4 * time.Hour).UTC()
	for _, tc := range []struct {
		name string
		set  func(*bundle.Settings)
		want string
	}{
		{"emergency switch", func(s *bundle.Settings) { s.EmergencyBlockedUntil = until.Format(time.RFC3339Nano) }, ApprovalEmergency},
		{"unreadable emergency time", func(s *bundle.Settings) { s.EmergencyBlockedUntil = "18:00" }, ApprovalRefused},
		{"minimum version", func(s *bundle.Settings) { s.MinGuardVersion, s.RefuseApprovalsBelowMin = "0.0.1", true }, ApprovalOutdated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := payloadOf[bundle.Membership](t, []byte(vs["BV-04"].Envelope))
			tc.set(&m.Settings)
			h := newSyncHome(t, v.KeySet, sealWith(t, kidPinned, bundle.MembershipPayloadType, m), v.Envelope, "")
			f, a := newApprovalControl(t)
			f.now, f.home, a.Home, a.GuardVersion = now, h.home, h.home, ""
			got := a.Resolve(t.Context(), apQuery("/work/app", apRule, now))
			if got.State != tc.want || f.creates != 0 || tc.want == ApprovalEmergency && !got.Until.Equal(until) {
				t.Fatalf("%+v, creates %d; want %s without asking Control", got, f.creates, tc.want)
			}
		})
	}
}
