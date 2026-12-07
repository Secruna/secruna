// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/hook"
)

// HookApprovals is the approvals factory that package main hands to the hook (guard-runtime §4.4
// step 3). It lives here because internal/controlclient, whose net/http the hook package must not
// link (§2.1 rule 2), may be imported only by the hook and this package (rule R4). The hook calls
// it only for an approver-routed Ask of an enrolled device; it builds no command tree. An error,
// for an enrolment or a client that cannot be built, leaves the hook without Control, and the
// rule's on_unreachable decides (fail closed).
func HookApprovals(ctx context.Context, home, version string) (hook.ApprovalFunc, error) {
	approvals, err := controlclient.OpenApprovals(ctx, home, version)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
		return hook.ApprovalAnswer(approvals.Resolve(ctx, controlclient.ApprovalQuery(q)))
	}, nil
}
