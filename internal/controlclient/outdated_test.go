// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

func TestOutdatedKeepsLocalDecisions(t *testing.T) {
	f, a := newApprovalControl(t)
	f.faults = map[string]*apFault{"create": {status: 403, code: "device.outdated"}}
	calls := 0
	r := hook.Resolver{NativePrompt: hook.DefaultNativePrompt(), Approvals: func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
		calls++
		return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
	}}
	q := apQuery("/work/app", apRule, apStart())
	req := hook.Request{Decision: "ask", Mode: "enforce", Route: "approvers:acme", RuleID: apRule, Reason: q.Reason, ActionFingerprint: q.Fingerprint, SessionMode: "interactive", Client: "claude-code", Surface: "cli", ClientVersion: "2.1.328", Event: "PreToolUse", PermissionMode: "default", EventID: q.EventID, Enrolled: true, TimeoutS: 1800, OnUnreachable: "ask_self", Started: apStart(), Bind: q.Bind}
	got := r.Resolve(t.Context(), req)
	if got.Outcome != hook.Deny || !strings.Contains(got.Message, "below the organisation's minimum") {
		t.Fatalf("refusal: %+v", got)
	}
	for _, decision := range []string{"auto", "blocked"} {
		req.Decision = decision
		before := calls
		got = r.Resolve(t.Context(), req)
		baseline := (hook.Resolver{}).Resolve(t.Context(), req)
		if got.Outcome != baseline.Outcome || calls != before {
			t.Fatalf("%s changed: %+v baseline %+v", decision, got, baseline)
		}
	}
}

func TestMinimumGuardVersion(t *testing.T) {
	for _, tc := range []struct {
		version, minimum string
		want             bool
		bad              bool
	}{
		{"0.2.0", "0.3.0", true, false},
		{"0.3.0", "0.3.0", false, false},
		{"0.3.0-rc.1", "0.3.0", true, false},
		{"0.3.0+build", "0.3.0", false, false},
		{"unknown", "0.3.0", true, false},
		{"0.3.0", "broken", false, true},
		{"v0.4.0", "0.3.0", false, false},
		{"01.4.0", "0.3.0", true, false},
		{"0.4", "0.3.0", true, false},
		{"0.4.0-", "0.3.0", true, false},
		{"0.4.0+", "0.3.0", true, false},
		{"0.4.0-rc..1", "0.3.0", true, false},
		{"0.4.0-rc_1", "0.3.0", true, false},
		{"0.4.0", "0.3.0-rc.1", false, true},
	} {
		got, err := BelowGuardMinimum(tc.version, tc.minimum)
		if got != tc.want || (err != nil) != tc.bad {
			t.Fatalf("minimum comparison: %q %q: %v %v", tc.version, tc.minimum, got, err)
		}
	}
}

func TestOutdatedHeldMembershipRefusesBeforeNetwork(t *testing.T) {
	vectors := syncVectors(t)
	vector := vectors["BV-04"]
	membership := payloadOf[bundle.Membership](t, vector.Envelope)
	membership.Settings.MinGuardVersion = "0.3.0"
	membership.Settings.RefuseApprovalsBelowMin = true
	sealed := sealWith(t, kidPinned, bundle.MembershipPayloadType, membership)
	for _, tc := range []struct {
		raw  []byte
		want string
	}{{sealed, ApprovalOutdated}, {[]byte(`{}`), ApprovalRefused}} {
		home := newSyncHome(t, vector.KeySet, tc.raw, nil, "")
		a := Approvals{Home: home.home, GuardVersion: "0.2.0"}
		if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart())); got.State != tc.want {
			t.Fatalf("held membership: %+v", got)
		}
	}
}
