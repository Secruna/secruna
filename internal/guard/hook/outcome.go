// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import "github.com/secruna/secruna/pkg/schema"

// Outcome is an outcome of guard-runtime §3.1: what the hook does with a decision.
type Outcome string

// The outcomes of guard-runtime §3.1.
const (
	NoObjection     Outcome = "no_objection"
	PreApprove      Outcome = "pre_approve"
	AskNative       Outcome = "ask_native"
	DenyGrantNeeded Outcome = "deny_grant_needed"
	AllowByGrant    Outcome = "allow_by_grant"
	DenyWaiting     Outcome = "deny_waiting"
	Deny            Outcome = "deny"
	FailClosed      Outcome = "fail_closed"
	FailOpen        Outcome = "fail_open"
)

// Resolution is the member resolution of the guard.decision event (§3.1, last column).
type Resolution string

// The resolutions of guard-runtime §3.1.
const (
	ResolutionNone              Resolution = "none"
	ResolutionNativePrompt      Resolution = "native_prompt"
	ResolutionLocalGrantPending Resolution = "local_grant_pending"
	ResolutionLocalGrant        Resolution = "local_grant"
	ResolutionApproverApproved  Resolution = "approver_approved"
	ResolutionHoldElapsed       Resolution = "hold_elapsed"
	ResolutionApproverDenied    Resolution = "approver_denied"
	ResolutionExpired           Resolution = "expired"
	ResolutionLapsed            Resolution = "lapsed"
	ResolutionUnreachableDenied Resolution = "unreachable_denied"
	ResolutionUnattendedBlocked Resolution = "unattended_blocked"
	ResolutionInternalError     Resolution = "internal_error"
	// Control was unreachable and ask_self of the rule let the requester decide (§4.4 step 3.6).
	ResolutionUnreachableAskSelf Resolution = "unreachable_ask_self"
)

// Result is the one outcome of a decision, with the members of the event and the text for the
// client. Message is empty for the outcomes that write nothing (no_objection, allow_by_grant,
// fail_open).
type Result struct {
	Outcome    Outcome
	Enforced   bool
	Resolution Resolution
	DecisionID string // the d_id of the pending decision; deny_grant_needed only
	Message    string // §3.2, redacted, at most 1,000 characters
	// Mismatch is ApprovalAnswer.Mismatch, for the decision record only: a replay writes none.
	Mismatch *schema.Approval `json:"-"`
}

// OutcomeEnforced is the column enforced of §3.1: no_objection is enforced only for auto,
// fail_open never; every other outcome, and an unknown one, is enforced.
func OutcomeEnforced(o Outcome, decision string) bool {
	switch o {
	case NoObjection:
		return decision == "auto"
	case FailOpen:
		return false
	case PreApprove, AskNative, DenyGrantNeeded, AllowByGrant, DenyWaiting, Deny, FailClosed:
		return true
	}

	return true
}

// OutcomeResolutions is the column resolution of §3.1: the resolutions an outcome may carry,
// in the order of the table; nil for an unknown outcome.
func OutcomeResolutions(o Outcome) []Resolution {
	switch o {
	case NoObjection, PreApprove:
		return []Resolution{ResolutionNone}
	case AskNative:
		return []Resolution{ResolutionNativePrompt}
	case DenyGrantNeeded:
		return []Resolution{ResolutionLocalGrantPending, ResolutionUnreachableAskSelf}
	case AllowByGrant:
		return []Resolution{ResolutionLocalGrant, ResolutionApproverApproved, ResolutionUnreachableAskSelf}
	case DenyWaiting:
		return []Resolution{ResolutionHoldElapsed}
	case Deny:
		return []Resolution{
			ResolutionNone, ResolutionApproverDenied, ResolutionExpired, ResolutionLapsed,
			ResolutionUnreachableDenied, ResolutionUnattendedBlocked,
		}
	case FailClosed, FailOpen:
		return []Resolution{ResolutionInternalError}
	}

	return nil
}

// internalError is the failure rule of §9.1 for an internal error in enforce mode (observe mode never
// reaches it: step 1 of §4.4 answers first). It fails open only when on_error is allow and the
// session is interactive.
func internalError(session string, onErrorAllow bool) Result {
	if onErrorAllow && session == string(ModeInteractive) {
		return Result{Outcome: FailOpen, Enforced: false, Resolution: ResolutionInternalError}
	}

	return Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: failClosedText}
}
