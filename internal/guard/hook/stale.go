// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// The final built-in rule of the maximum policy age (guard-runtime §14.5, SEC-159).
const (
	staleRuleID = "builtin/policy-stale"
	staleReason = "policy_stale"
)

// staleDecision applies an exceeded maximum policy age to d. In an unattended session of an enforce-mode policy
// every decision becomes blocked by builtin/policy-stale; in observe mode the record only says that it would have
// been blocked. An interactive session keeps its decision (its Ask messages carry the note instead).
func staleDecision(d schema.Decision, unattended, observe bool) schema.Decision {
	switch {
	case !unattended:
		return d
	case observe:
		// Keep the policy's own blocking rule for observe-before-enforce reporting.
		if d.Would == nil || d.Would.Decision != "blocked" {
			d.Would = &schema.Would{Decision: "blocked", RuleID: staleRuleID, Reason: staleReason}
		}
		return d
	}
	return schema.Decision{
		Schema: d.Schema, Decision: "blocked", Enforced: true, Mode: "enforce", RuleID: staleRuleID, Reason: staleReason,
		MatchedRules: d.MatchedRules, PolicyHash: d.PolicyHash, BundleVersion: d.BundleVersion, SessionMode: d.SessionMode,
		ActionFingerprint: d.ActionFingerprint,
	}
}

// staleResult gives the deny of builtin/policy-stale the message of §3.2 (stale_unattended), which names the limit,
// and appends the stale-policy note to the message of a call that waits for an approver (§14.5 point 2). The other
// Ask messages carry the note already. hours is 0 when the policy is not stale.
func staleResult(set *secrets.Set, d schema.Decision, res Result, hours int) Result {
	switch {
	case d.RuleID == staleRuleID && res.Outcome == Deny:
		res.Message = Message(set, MessageInput{Situation: SituationStaleUnattended, StaleHours: hours})
	case res.Outcome == DenyWaiting:
		res.Message += staleNote(hours) // the capped request id and group keep the sum below maxMessage
	}
	return res
}
