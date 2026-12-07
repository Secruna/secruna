// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"time"
)

// The answers of the approver route (guard-runtime §4.4 step 3), as internal/controlclient
// returns them.
const (
	ApprovalAllowed     = "allowed"
	ApprovalDenied      = "denied"
	ApprovalExpired     = "expired"
	ApprovalLapsed      = "lapsed"
	ApprovalWaiting     = "waiting"
	ApprovalUnreachable = "unreachable"
	ApprovalRevoked     = "revoked"
	ApprovalOutdated    = "outdated"
	ApprovalEmergency   = "emergency"
	ApprovalRefused     = "refused" // Control refused the request: deny, never on_unreachable
)

// ApprovalQuery is one approver-routed Ask. It has the fields of controlclient.ApprovalQuery
// in the same order, so a value converts between the two: the hook declares what it consumes
// and does not import the client, whose net/http the fast path must not link (§2.1 rule 2).
type ApprovalQuery struct {
	Key         string
	Fingerprint string
	RuleID      string
	Group       string
	Reason      string
	PolicyHash  string
	SessionMode string
	Client      string
	EventID     string
	TimeoutS    int
	HoldS       int
	GrantValidS int
	Started     time.Time
}

// ApprovalAnswer is the result of one approver-routed Ask (controlclient.ApprovalAnswer).
type ApprovalAnswer struct {
	State     string
	RequestID string
	Comment   string
	ExpiresAt time.Time
	Until     time.Time
}

// ApprovalFunc runs steps 3.2 to 3.7 of §4.4 against Control: the only network access of the
// hook (rule R4).
type ApprovalFunc func(context.Context, ApprovalQuery) ApprovalAnswer

// ApprovalsFactory builds the approvals client of an enrolled device from its home; an error
// is Control unreachable.
type ApprovalsFactory func(ctx context.Context, home, version string) (ApprovalFunc, error)

// DefaultHold is hold_s when the rule does not set it (K6).
const DefaultHold = 90
