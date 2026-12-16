// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/hook"
)

func TestOutsideHoursHook(t *testing.T) {
	f, a := newApprovalControl(t)
	f.faults["create"] = &apFault{status: 409, body: map[string]any{
		"code": "approval.outside_hours", "next_available_at": "2026-11-23T08:00:00Z",
	}}
	r := hook.Resolver{NativePrompt: hook.DefaultNativePrompt(), Approvals: func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
		return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
	}}
	q := apQuery("/work/app", apRule, apStart())
	req := hook.Request{
		Decision: "ask", Mode: "enforce", Route: "approvers:acme", RuleID: apRule,
		Reason: q.Reason, ActionFingerprint: q.Fingerprint, SessionMode: "interactive",
		Client: "claude-code", Surface: "cli", ClientVersion: "2.1.328", Event: "PreToolUse",
		PermissionMode: "default", EventID: q.EventID, Enrolled: true, TimeoutS: 1800,
		OnUnreachable: "ask_self", Started: apStart(), Bind: q.Bind,
	}
	got := r.Resolve(t.Context(), req)
	if got.Outcome != hook.Deny || len(f.waits) != 0 || f.consumes != 0 {
		t.Fatalf("outside hours must deny immediately: %+v; waits=%v consumes=%d", got, f.waits, f.consumes)
	}
	if !strings.Contains(got.Message, "08:00 UTC") {
		t.Fatalf("hook omitted the approvers' return time: %q", got.Message)
	}
}
