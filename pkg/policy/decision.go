// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// decisionSchema is the schema member of the decision record (A.7).
const decisionSchema = "secruna.decision/v1"

// The caps of secruna.decision/v1 that a policy can exceed; text is counted in code points.
const (
	maxMatchedRules = 256
	maxRuleDecision = 64
	maxCompileNotes = 32
	maxCompileNote  = 256
	maxRecordReason = 200 // reason and would.reason
)

// clip shortens s to at most n code points; a shortened text ends in an ellipsis.
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}

	return s
}

// recordReason is a reason as the record holds it. Parse refuses a rule with an empty or an
// overlong reason; a policy from another source is not checked for it, and its record must
// still validate.
func recordReason(s string) string {
	return clip(cmp.Or(s, "The deciding rule gives no reason."), maxRecordReason)
}

// capMatched bounds matched_rules to the cap of the schema and returns the compile note that
// says how many it left out. Shadowed elements go first, the last ones before the others; the
// elements named in keep never go, and the order of the rest does not change.
func capMatched(all []schema.MatchedRule, keep ...string) ([]schema.MatchedRule, []string) {
	excess := len(all) - maxMatchedRules
	if excess <= 0 {
		return all, nil
	}

	drop, left := make([]bool, len(all)), excess

	for _, status := range []string{statusShadowed, statusObserved, statusRejected, statusRelaxed} {
		for i := len(all) - 1; i >= 0 && left > 0; i-- {
			if all[i].Status == status && !slices.Contains(keep, all[i].RuleID) {
				drop[i], left = true, left-1
			}
		}
	}

	out := make([]schema.MatchedRule, 0, maxMatchedRules)

	for i, m := range all {
		if !drop[i] {
			out = append(out, m)
		}
	}

	return out, []string{fmt.Sprintf("matched_rules: %d of %d omitted", excess, len(all))}
}

// capNotes bounds compile_notes to the caps of the schema. When notes are left out, the last
// one says how many. It changes notes in place.
func capNotes(notes []string) []string {
	if n := len(notes); n > maxCompileNotes {
		notes = append(notes[:maxCompileNotes-1], fmt.Sprintf("compile_notes: %d of %d omitted", n-maxCompileNotes+1, n))
	}

	for i := range notes {
		notes[i] = clip(notes[i], maxCompileNote)
	}

	return notes
}

// defaultReason is the fixed sentence of a default key (A.7, reason). A key without a
// sentence of its own, and the key other, take the sentence of other.
func defaultReason(key string) string {
	if strings.HasPrefix(key, "mcp.") && key != unlistedKey {
		return "The MCP registry of the policy decides this tool."
	}

	reasons := map[string]string{
		"shell.read":              "Reads local state only.",
		"shell.local":             "Changes local state only.",
		"shell.publish":           "This command changes shared or remote state.",
		"shell.outbound":          "This command sends a message or data to a destination outside this machine.",
		"shell.unknown":           "This command could not be classified.",
		"file_read.in_workspace":  "Reads a file inside the workspace.",
		"file_read.elsewhere":     "Reads a file outside the workspace.",
		"file_write.in_workspace": "Writes a file inside the workspace.",
		"file_write.elsewhere":    "Writes a file outside the workspace.",
		"net_fetch":               "Fetches content from the network.",
		"subagent":                "Starts a subagent.",
		unlistedKey:               "This MCP server is not in the policy.",
	}

	return cmp.Or(reasons[key], "No rule of the policy names this kind of action.")
}

// word is the decision word of a then; whatever is neither auto nor ask is blocked.
func word(t Then) Decision {
	switch strictness(t) {
	case 0:
		return DecisionAuto
	case 1, 2, 3:
		return DecisionAsk
	}

	return DecisionBlocked
}

// route is the route of an ask (A.7): self, or approvers:<group>; empty for another decision.
func route(t Then) string {
	switch {
	case word(t) != DecisionAsk:
		return ""
	case t.Ask.Approvers == "":
		return "self"
	}

	return "approvers:" + t.Ask.Approvers
}

// describe is the decision member of matched_rules: auto, ask(self), ask(approvers:<g>),
// ask(approvers:<g>,two_person) or blocked. A group name that does not fit the cap of the
// schema is shortened; the route of the record carries the whole name of the group asked.
func describe(t Then) string {
	if word(t) != DecisionAsk {
		return string(word(t))
	}

	end := ")"
	if t.Ask.TwoPerson && t.Ask.Approvers != "" {
		end = ",two_person)"
	}

	return clip("ask("+route(t), maxRuleDecision-len(end)) + end
}

// askOptions resolves the options of an approver route with the defaults of A.3.1.
// grant_valid_s is present only when the rule sets it: its default depends on the session.
func askOptions(o AskOptions) *schema.AskOptions {
	out := &schema.AskOptions{
		TimeoutS: int(DefaultTimeout), HoldS: int(DefaultHold), TwoPerson: o.TwoPerson, AllowSelfApproval: o.AllowSelfApproval,
		OnUnreachable: "deny", Context: cmp.Or(o.Context, "redacted"), IncludeDiff: o.IncludeDiff,
	}

	if o.OnUnreachable == "ask_self" {
		out.OnUnreachable = o.OnUnreachable
	}

	if o.Timeout != nil {
		out.TimeoutS = int(*o.Timeout)
	}

	if o.Hold != nil {
		out.HoldS = int(*o.Hold)
	}

	if o.GrantValidity != nil {
		valid := int(*o.GrantValidity)
		out.GrantValidS = &valid
	}

	return out
}

// decide writes the members of the record that the deciding outcome gives (A.7).
func decide(rec *schema.Decision, o outcome) {
	rec.Decision, rec.Route = string(word(o.then)), route(o.then)
	rec.RuleID, rec.Reason = o.rule, recordReason(o.reason)
	rec.ExceptionID, rec.DefaultUsed = o.exception, o.defaultUsed

	if strings.HasPrefix(rec.Route, "approvers:") {
		rec.Ask = askOptions(o.then.Ask)
	}

	if o.then.SkipNativePrompt && rec.Decision == string(DecisionAuto) {
		rec.SkipNativePrompt = &o.then.SkipNativePrompt
	}
}

// matched lists the elements as matched_rules. An element in observe mode that decided, or
// that took no part because an enforce-mode element decided, is observe_only.
func matched(elements []element) []schema.MatchedRule {
	out := make([]schema.MatchedRule, 0, len(elements))

	for _, x := range elements {
		if x.mode != ModeEnforce {
			x.mode = ModeObserve
			if x.status == statusApplied || x.status == "" {
				x.status = statusObserved
			}
		}

		out = append(out, schema.MatchedRule{
			RuleID: x.id, Layer: string(x.layer), Decision: describe(x.then), Mode: string(x.mode), Status: x.status, RelaxedBy: x.relaxedBy,
		})
	}

	return out
}

// transform is the unattended transform (A.4.3, PR-5), applied after the decision is
// computed: an ask for the person at the keyboard becomes blocked, in the record and in would.
// Approver requests cannot fall back to the keyboard in unattended sessions (A.3.1).
// would was selected by strictness before this transform (A.5.3); keep that evidence
// even when the transformed result is now as strict as or stricter than would.
func transform(rec *schema.Decision) {
	yes := true

	if rec.Ask != nil && rec.Ask.OnUnreachable == "ask_self" {
		rec.Ask.OnUnreachable = "deny"
	}

	if rec.Decision == string(DecisionAsk) && rec.Route == "self" {
		rec.Decision, rec.Route, rec.UnattendedTransform = string(DecisionBlocked), "", &yes
	}

	if w := rec.Would; w != nil && w.Decision == string(DecisionAsk) && w.Route == "self" {
		w.Decision, w.Route, rec.UnattendedTransform = string(DecisionBlocked), "", &yes
	}
}
