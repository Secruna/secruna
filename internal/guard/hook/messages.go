// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/secrets"
)

// Situation names one row of the message table of guard-runtime §3.2.
type Situation string

// The rows of §3.2.
const (
	SituationBlocked         Situation = "blocked"          // deny (blocked)
	SituationAskNative       Situation = "ask_native"       // ask_native
	SituationGrantNeeded     Situation = "grant_needed"     // deny_grant_needed
	SituationWaiting         Situation = "waiting"          // deny_waiting
	SituationApproverDenied  Situation = "approver_denied"  // deny, approver denied
	SituationExpired         Situation = "expired"          // deny, expired
	SituationLapsed          Situation = "lapsed"           // deny, lapsed
	SituationUnreachable     Situation = "unreachable"      // deny, approvers unreachable
	SituationRevoked         Situation = "revoked"          // deny, device revoked
	SituationOutdated        Situation = "outdated"         // deny, below the organisation minimum
	SituationOutsideHours    Situation = "outside_hours"    // deny outside approver hours
	SituationEmergency       Situation = "emergency"        // deny, emergency switch (FR-4.17)
	SituationUnattended      Situation = "unattended"       // deny, unattended Ask
	SituationStaleUnattended Situation = "stale_unattended" // deny, unattended under a stale policy
	SituationFailClosed      Situation = "fail_closed"      // fail_closed
	SituationPreApprove      Situation = "pre_approve"      // pre_approve (log only)
)

const (
	maxMessage     = 1000 // characters of a whole message (§3.2)
	maxReason      = 200  // characters of a reason, an agent hint or an approver comment after redaction (§3.2)
	maxID          = 128  // characters of a rule id, a decision or request id or a group after redaction (not in §3.2; bounds the message)
	prefix         = "Secruna Guard: "
	failClosedText = prefix + `BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".`
)

// MessageInput is the material of one message. Every string is redacted (point R3 of
// guard-runtime §7, log form) and capped before it is substituted.
type MessageInput struct {
	Situation      Situation
	Reason         string    // the rule's reason
	RuleID         string    // the qualified rule id
	Hint           string    // the rule's agent_hint; blocked only
	DecisionID     string    // d_id of the pending decision
	RequestID      string    // r_id of the approval request
	Group          string    // the approver group
	Comment        string    // the approver's comment
	At             time.Time // expiry (waiting) or end of the suspension (emergency); rendered HH:MM UTC
	TimeoutMinutes int       // the approval timeout (expired)
	StaleHours     int       // > 0: the stale-policy note (ask_native, grant_needed) or the hours (stale_unattended)
}

// Message returns the exact text of §3.2 for in, built only from redacted material and at most
// 1,000 characters long. set is the redaction pattern set (nil: the built-in set). An unknown
// situation gives the fail-closed text.
func Message(set *secrets.Set, in MessageInput) string {
	if set == nil {
		set = secrets.Default()
	}

	clean := func(s string, limit int) string { return redactChars(set, s, limit) }
	// A reason is one sentence with its full stop (defaultReason); the template adds " (rule <id>)."
	// after it, so the stop is dropped, as the examples of guard-runtime §21 show.
	reason, id := strings.TrimSuffix(clean(in.Reason, maxReason), "."), clean(in.RuleID, maxID)
	rid, group := clean(in.RequestID, maxID), clean(in.Group, maxID)
	hhmm := in.At.UTC().Format("15:04")

	var text string

	switch in.Situation {
	case SituationBlocked:
		text = prefix + "BLOCKED — " + reason + " (rule " + id + "). Do not retry."
		if hint := clean(in.Hint, maxReason); hint != "" {
			text += " " + hint
		}
	case SituationAskNative:
		text = prefix + reason + " (rule " + id + ")." + staleNote(in.StaleHours)
	case SituationGrantNeeded:
		did := clean(in.DecisionID, maxID)
		text = prefix + "APPROVAL NEEDED — " + reason + " (rule " + id + "). Decision " + did +
			`. Stop and tell the user to run "secruna guard approve ` + did +
			`" in a terminal, then retry the same command once.` + staleNote(in.StaleHours)
	case SituationWaiting:
		text = prefix + "WAITING FOR APPROVAL — request " + rid + " was sent to " + group + " and expires at " + hhmm +
			" UTC. Do not retry before the user confirms it was approved; then retry the same command once."
	case SituationApproverDenied:
		text = prefix + "DENIED by an approver (request " + rid + ")"
		stop := "."
		if comment := clean(in.Comment, maxReason); comment != "" {
			text += `: "` + comment + `"`
			if strings.HasSuffix(comment, ".") || strings.HasSuffix(comment, "!") || strings.HasSuffix(comment, "?") {
				stop = "" // the comment ends its own sentence, as in the hook-io example
			}
		}
		text += stop + " Do not retry."
	case SituationExpired:
		text = prefix + "DENIED — no approver answered within " + strconv.Itoa(in.TimeoutMinutes) + " minutes (request " + rid + ")."
	case SituationLapsed:
		text = prefix + "DENIED — the approval for request " + rid +
			" was not used within its validity. Ask the user whether to request it again."
	case SituationUnreachable:
		text = prefix + "DENIED — the approvers are unreachable at the moment (rule " + id + "). Tell the user; do not retry."
	case SituationRevoked:
		text = prefix + "DENIED — this device's enrolment was revoked, so approvals are unavailable (rule " + id + "). Tell the user."
	case SituationOutdated:
		text = prefix + "DENIED — this secruna version is below the organisation's minimum, so approvals are unavailable (rule " +
			id + "). Tell the user to update secruna."
	case SituationOutsideHours:
		back := ""
		if !in.At.IsZero() {
			back = "; approvers return at " + in.At.UTC().Format("2006-01-02 15:04") + " UTC"
		}
		text = prefix + "DENIED — outside working hours" + back + " (rule " + id + "). Tell the user; do not retry."
	case SituationEmergency:
		until := " until " + hhmm + " UTC"
		if in.At.IsZero() {
			until = "" // Control sent no end: name no time rather than a made-up one
		}
		text = prefix + "BLOCKED — approvals are suspended by your organisation" + until + " (rule " + id + "). Do not retry."
	case SituationUnattended:
		text = prefix + "BLOCKED — " + reason + " (rule " + id + "). This is an unattended run with no person to approve it;" +
			" do not work around this, list it for the user in your report."
	case SituationStaleUnattended:
		text = prefix + "BLOCKED — this device has not received its organisation's policy for more than " +
			strconv.Itoa(in.StaleHours) + " hours, so unattended runs are stopped (rule builtin/policy-stale). List it for the user in your report."
	case SituationPreApprove:
		text = prefix + "pre-approved by rule " + id + "."
	case SituationFailClosed:
		text = failClosedText
	default:
		text = failClosedText // an unknown situation fails closed
	}

	return capChars(text, maxMessage)
}

// redactChars returns s redacted in log form (point R3) and cut to at most chars characters, on a
// character boundary and never inside a replacement token.
func redactChars(set *secrets.Set, s string, chars int) string {
	out := set.Redact(s, secrets.FormLog)

	n := 0
	for i := range out {
		if n == chars {
			return set.RedactLimit(s, secrets.FormLog, i) // i is the byte offset of character chars+1
		}
		n++
	}

	return out
}

// staleNote is the sentence appended under a stale policy in an interactive session (SEC-159).
func staleNote(hours int) string {
	if hours <= 0 {
		return ""
	}

	return " Note: this device has not received its organisation's policy for more than " + strconv.Itoa(hours) + " hours."
}

// capChars truncates s to at most n characters. The substituted values are capped before, so
// that a valid message never reaches the cap; this is the defensive bound of §3.2.
func capChars(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}

	var b strings.Builder
	for i, r := range []rune(s) {
		if i == n {
			break
		}
		b.WriteRune(r)
	}

	return b.String()
}
