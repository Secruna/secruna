// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// decisionSchema is the schema member of the decision record (A.7).
const decisionSchema = "secruna.decision/v1"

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
// ask(approvers:<g>,two_person) or blocked.
func describe(t Then) string {
	switch {
	case word(t) != DecisionAsk:
		return string(word(t))
	case t.Ask.TwoPerson && t.Ask.Approvers != "":
		return "ask(approvers:" + t.Ask.Approvers + ",two_person)"
	}

	return "ask(" + route(t) + ")"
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
	rec.RuleID, rec.Reason = o.rule, o.reason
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
func transform(rec *schema.Decision) {
	yes := true

	if rec.Decision == string(DecisionAsk) && rec.Route == "self" {
		rec.Decision, rec.Route, rec.UnattendedTransform = string(DecisionBlocked), "", &yes
	}

	if w := rec.Would; w != nil && w.Decision == string(DecisionAsk) && w.Route == "self" {
		w.Decision, w.Route, rec.UnattendedTransform = string(DecisionBlocked), "", &yes
	}
}
