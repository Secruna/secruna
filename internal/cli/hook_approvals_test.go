// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/secruna/secruna/internal/guard/hook"
)

// HookApprovals has the hook's factory type, so main can hand it to hook.MainWith.
var _ hook.ApprovalsFactory = HookApprovals

// TestHookApprovalsFailsClosedWithoutEnrolment: a home without control/device.json gives no
// approvals client, so the hook resolves an approver-routed Ask through on_unreachable.
func TestHookApprovalsFailsClosedWithoutEnrolment(t *testing.T) {
	t.Parallel()

	fn, err := HookApprovals(t.Context(), t.TempDir(), "0.1.0")
	if err == nil || fn != nil {
		t.Fatalf("HookApprovals on an unenrolled home = (%v, %v), want (nil, an error)", fn != nil, err)
	}
}
