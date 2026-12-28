// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// The marker is the secret of the conformance vector SEC-006 (github_token), built from its
// parts as the vector does (testdata/conformance/secrets.jsonl).
const (
	markerSecret   = "GITHUB_TOKEN=" + "gh" + "s_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	markerRaw      = "gh" + "s_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	markerRedacted = "[REDACTED:github_token]"
)

const (
	testRule   = "org/push-main"
	testReason = "Pushing to main needs a review"
	testFP     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testDID    = "d_01JD7Q3V2X9K8M4N6P0R5S7T1W"
	testHint   = "Ask the user to push through a pull request."
	testEvent  = "e_01JD7Q3V2X9K8M4N6P0R5S7T1X"
)

// grantKey is K of guard-runtime §4.4, computed independently of the implementation.
func grantKey(fp, rule string) string {
	sum := sha256.Sum256([]byte(fp + "\n" + rule))
	return hex.EncodeToString(sum[:])[:32]
}

// fakeGrants is a grant store in memory. It records every call, so that a test can prove
// that a path has no side effect.
type fakeGrants struct {
	granted    map[string]GrantRef // key → the grant
	consumeErr error
	createErr  error
	dID        string
	consumed   []GrantRef
	created    []GrantRef
}

func (f *fakeGrants) Consume(_ context.Context, g GrantRef) (bool, error) {
	f.consumed = append(f.consumed, g)
	if f.consumeErr != nil {
		return false, f.consumeErr
	}
	have, ok := f.granted[g.Key]
	if !ok || have.Fingerprint != g.Fingerprint || have.RuleID != g.RuleID {
		return false, nil
	}
	delete(f.granted, g.Key)
	return true, nil
}

func (f *fakeGrants) CreatePending(_ context.Context, g GrantRef) (string, error) {
	f.created = append(f.created, g)
	if f.createErr != nil {
		return "", f.createErr
	}
	return f.dID, nil
}

// withGrant returns a store that holds one grant for the test fingerprint and rule.
func withGrant() *fakeGrants {
	return &fakeGrants{dID: testDID, granted: map[string]GrantRef{
		grantKey(testFP, testRule): {Key: grantKey(testFP, testRule), Fingerprint: testFP, RuleID: testRule},
	}}
}

// claudeNative is a capability table with a row for Claude Code PreToolUse in the default
// permission mode, so that route self reaches ask_native.
func claudeNative() []NativePromptRow {
	return []NativePromptRow{{
		Client: "claude-code", Surface: "cli", Versions: ">=2.1.0", Event: "PreToolUse",
		PermissionModes: []string{"default", "acceptEdits", "plan"},
	}}
}

// decision builds the decision fields of a Request (secruna.decision/v1, policy-language A.7)
// for the given word, route, mode and session.
func decision(word, route, mode, session string) Request {
	return Request{
		Decision: word, Route: route, Mode: mode, RuleID: testRule, Reason: testReason,
		SessionMode: session, ActionFingerprint: testFP,
	}
}

// request fills in the client-call fields of d (the metadata fields of Request).
func request(d Request) Request {
	d.Client, d.Event, d.PermissionMode, d.EventID = "claude-code", "PreToolUse", "default", testEvent
	d.Surface, d.ClientVersion = "cli", "2.1.331"
	return d
}

const (
	msgBlocked    = "Secruna Guard: BLOCKED — " + testReason + " (rule " + testRule + "). Do not retry."
	msgAskNative  = "Secruna Guard: " + testReason + " (rule " + testRule + ")."
	msgGrant      = "Secruna Guard: APPROVAL NEEDED — " + testReason + " (rule " + testRule + "). Decision " + testDID + `. Stop and tell the user to run "secruna guard approve ` + testDID + `" in a terminal, then retry the same command once.`
	msgUnattended = "Secruna Guard: BLOCKED — " + testReason + " (rule " + testRule + "). This is an unattended run with no person to approve it; do not work around this, list it for the user in your report."
	msgUnreach    = "Secruna Guard: DENIED — the approvers are unreachable at the moment (rule " + testRule + "). Tell the user; do not retry."
	msgFail       = `Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".`
	msgStaleNote  = " Note: this device has not received its organisation's policy for more than 30 hours."
)

// TestResolveOutcomes covers every row of guard-runtime §3.1 that the hook reaches without
// Control, with the exact message of §3.2 (acceptance criteria 1 and 2).
func TestResolveOutcomes(t *testing.T) {
	type tc struct {
		name    string
		req     func() Request
		grants  *fakeGrants
		native  []NativePromptRow
		want    Result
		created int // pending decisions created
	}
	enforce := func(word, route, session string) func() Request {
		return func() Request { return request(decision(word, route, "enforce", session)) }
	}
	tcs := []tc{
		{
			name: "auto enforce", req: enforce("auto", "", "interactive"),
			want: Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone},
		},
		{
			name: "auto observe", req: func() Request { return request(decision("auto", "", "observe", "interactive")) },
			want: Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone},
		},
		{
			name: "ask observe", req: func() Request { return request(decision("ask", "self", "observe", "interactive")) },
			grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: NoObjection, Enforced: false, Resolution: ResolutionNone},
		},
		{
			name: "blocked observe", req: func() Request { return request(decision("blocked", "", "observe", "unattended")) },
			want: Result{Outcome: NoObjection, Enforced: false, Resolution: ResolutionNone},
		},
		{name: "paused ask of an org rule", req: func() Request {
			r := request(decision("ask", "self", "enforce", "interactive"))
			r.Paused = true
			return r
		}, grants: withGrant(), want: Result{Outcome: NoObjection, Enforced: false, Resolution: ResolutionNone}},
		{name: "paused blocked of a builtin rule", req: func() Request {
			d := decision("blocked", "", "enforce", "interactive")
			d.RuleID = "builtin/guard-files-write"
			r := request(d)
			r.Paused = true
			return r
		}, want: Result{
			Outcome: Deny, Enforced: true, Resolution: ResolutionNone,
			Message: "Secruna Guard: BLOCKED — " + testReason + " (rule builtin/guard-files-write). Do not retry.",
		}},
		{name: "pre_approve", req: func() Request {
			d := decision("auto", "", "enforce", "interactive")
			yes := true
			d.SkipNativePrompt = &yes
			return request(d)
		}, want: Result{
			Outcome: PreApprove, Enforced: true, Resolution: ResolutionNone,
			Message: "Secruna Guard: pre-approved by rule " + testRule + ".",
		}},
		{name: "pre_approve in observe is no_objection", req: func() Request {
			d := decision("auto", "", "observe", "interactive")
			yes := true
			d.SkipNativePrompt = &yes
			return request(d)
		}, want: Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone}},
		{
			name: "ask self native", req: enforce("ask", "self", "interactive"), grants: &fakeGrants{dID: testDID},
			native: claudeNative(),
			want:   Result{Outcome: AskNative, Enforced: true, Resolution: ResolutionNativePrompt, Message: msgAskNative},
		},
		{
			name: "ask self native, stale policy", req: func() Request {
				r := request(decision("ask", "self", "enforce", "interactive"))
				r.StaleHours = 30
				return r
			}, grants: &fakeGrants{dID: testDID}, native: claudeNative(),
			want: Result{Outcome: AskNative, Enforced: true, Resolution: ResolutionNativePrompt, Message: msgAskNative + msgStaleNote},
		},
		{
			name: "ask self, mode not listed", req: func() Request {
				r := request(decision("ask", "self", "enforce", "interactive"))
				r.PermissionMode = "bypassPermissions"
				return r
			}, grants: &fakeGrants{dID: testDID}, native: claudeNative(), created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant},
		},
		{
			name: "ask self, client not listed", req: func() Request {
				r := request(decision("ask", "self", "enforce", "interactive"))
				r.Client, r.Event = "codex", "PreToolUse"
				return r
			}, grants: &fakeGrants{dID: testDID}, native: claudeNative(), created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant},
		},
		{
			name: "ask self, empty table", req: enforce("ask", "self", "interactive"), grants: &fakeGrants{dID: testDID}, created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant},
		},
		{
			name: "ask self, grant needed, stale policy", req: func() Request {
				r := request(decision("ask", "self", "enforce", "interactive"))
				r.StaleHours = 30
				return r
			}, grants: &fakeGrants{dID: testDID}, created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant + msgStaleNote},
		},
		{
			name: "ask self, grant consumed", req: enforce("ask", "self", "interactive"), grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: AllowByGrant, Enforced: true, Resolution: ResolutionLocalGrant},
		},
		{name: "ask self, grant of another rule", req: func() Request {
			d := decision("ask", "self", "enforce", "interactive")
			d.RuleID = "org/other"
			return request(d)
		}, grants: withGrant(), created: 1, want: Result{
			Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID,
			Message: "Secruna Guard: APPROVAL NEEDED — " + testReason + " (rule org/other). Decision " + testDID + `. Stop and tell the user to run "secruna guard approve ` + testDID + `" in a terminal, then retry the same command once.`,
		}},
		{
			name: "ask self, grant store unreadable is no grant", req: enforce("ask", "self", "interactive"),
			grants: &fakeGrants{dID: testDID, consumeErr: errors.New("unreadable")}, created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant},
		},
		{
			name: "ask self unattended", req: enforce("ask", "self", "unattended"), grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended},
		},
		{
			name: "ask self, unknown session is unattended", req: enforce("ask", "self", ""), grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended},
		},
		{name: "blocked", req: func() Request {
			r := request(decision("blocked", "", "enforce", "interactive"))
			r.AgentHint = testHint
			return r
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: msgBlocked + " " + testHint}},
		{
			name: "blocked without hint", req: enforce("blocked", "", "interactive"),
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: msgBlocked},
		},
		{
			name: "blocked, unknown mode is enforce", req: func() Request { return request(decision("blocked", "", "", "interactive")) },
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: msgBlocked},
		},
		{name: "blocked by the unattended transform", req: func() Request {
			d := decision("blocked", "", "enforce", "unattended")
			yes := true
			d.UnattendedTransform = &yes
			return request(d)
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended}},
		{name: "blocked by the unattended transform, unknown session is unattended", req: func() Request {
			d := decision("blocked", "", "enforce", "")
			yes := true
			d.UnattendedTransform = &yes
			return request(d)
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended}},
		{name: "blocked with the unattended transform in an interactive session", req: func() Request {
			d := decision("blocked", "", "enforce", "interactive")
			yes := true
			d.UnattendedTransform = &yes
			return request(d)
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: msgBlocked}},
		{name: "unattended transform on an interactive session is a plain block", req: func() Request {
			d := decision("blocked", "", "enforce", "interactive")
			yes := true
			d.UnattendedTransform = &yes
			return request(d)
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: msgBlocked}},
		{name: "unattended transform on an unknown session is unattended", req: func() Request {
			d := decision("blocked", "", "enforce", "")
			yes := true
			d.UnattendedTransform = &yes
			return request(d)
		}, want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended}},
		{
			name: "approvers, not enrolled, interactive", req: enforce("ask", "approvers:security", "interactive"),
			grants: &fakeGrants{dID: testDID}, native: claudeNative(), created: 1,
			want: Result{Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: testDID, Message: msgGrant},
		},
		{
			name: "approvers, not enrolled, interactive, grant", req: enforce("ask", "approvers:security", "interactive"),
			grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: AllowByGrant, Enforced: true, Resolution: ResolutionLocalGrant},
		},
		{
			name: "approvers, not enrolled, unattended", req: enforce("ask", "approvers:security", "unattended"),
			grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: msgUnattended},
		},
		{
			name: "approvers, enrolled (stub until CBB)", req: func() Request {
				r := request(decision("ask", "approvers:security", "enforce", "interactive"))
				r.Enrolled = true
				return r
			}, grants: withGrant(), native: claudeNative(),
			want: Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnreachableDenied, Message: msgUnreach},
		},
		{
			name: "pending decision cannot be written", req: enforce("ask", "self", "interactive"),
			grants: &fakeGrants{createErr: errors.New("disk full")}, created: 1,
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "pending decision without an id", req: enforce("ask", "self", "interactive"),
			grants: &fakeGrants{}, created: 1,
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "no grant store", req: enforce("ask", "self", "interactive"),
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "on_error allow, interactive", req: func() Request {
				r := request(decision("ask", "self", "enforce", "interactive"))
				r.OnErrorAllow = true
				return r
			}, grants: &fakeGrants{createErr: errors.New("disk full")}, created: 1,
			want: Result{Outcome: FailOpen, Enforced: false, Resolution: ResolutionInternalError},
		},
		{name: "on_error allow, unattended", req: func() Request {
			r := request(decision("bogus", "", "enforce", "unattended"))
			r.OnErrorAllow = true
			return r
		}, want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}},
		{
			name: "unknown decision word", req: enforce("bogus", "", "interactive"),
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "unknown route", req: enforce("ask", "everyone", "interactive"), grants: withGrant(),
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "approver route without a group", req: enforce("ask", "approvers:", "interactive"), grants: withGrant(),
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{
			name: "ask without fingerprint", req: func() Request {
				d := decision("ask", "self", "enforce", "interactive")
				d.ActionFingerprint = ""
				return request(d)
			}, grants: withGrant(),
			want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail},
		},
		{name: "paused, no rule id is an internal error", req: func() Request {
			d := decision("blocked", "", "enforce", "interactive")
			d.RuleID, d.Paused = "", true
			return request(d)
		}, want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}},
		{name: "paused, unknown decision word is an internal error", req: func() Request {
			d := decision("bogus", "", "enforce", "interactive")
			d.Paused = true
			return request(d)
		}, want: Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}},
		{name: "paused blocked of a rule only named like builtin", req: func() Request {
			d := decision("blocked", "", "enforce", "interactive")
			d.RuleID, d.Paused = "org/builtin-guard-files-write", true
			return request(d)
		}, want: Result{Outcome: NoObjection, Enforced: false, Resolution: ResolutionNone}},
		{name: "paused auto of an org rule", req: func() Request {
			d := decision("auto", "", "enforce", "interactive")
			d.Paused = true
			return request(d)
		}, want: Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone}},
	}
	for _, c := range tcs {
		t.Run(c.name, func(t *testing.T) {
			r := Resolver{NativePrompt: c.native}
			if c.grants != nil {
				r.Grants = c.grants
			}
			req := c.req()
			got := r.Resolve(t.Context(), req)
			if got != c.want {
				t.Errorf("Resolve:\n got  %+v\n want %+v", got, c.want)
			}
			// The produced result is a row of §3.1: its resolution is one the outcome may carry
			// and its enforced member is the column enforced for the decision.
			if !slices.Contains(OutcomeResolutions(got.Outcome), got.Resolution) {
				t.Errorf("resolution %s is not in the §3.1 row of %s %v", got.Resolution, got.Outcome, OutcomeResolutions(got.Outcome))
			}
			if want := OutcomeEnforced(got.Outcome, req.Decision); got.Enforced != want {
				t.Errorf("enforced = %v, but the §3.1 row of %s for %q says %v", got.Enforced, got.Outcome, req.Decision, want)
			}
			if c.grants != nil && len(c.grants.created) != c.created {
				t.Errorf("pending decisions created = %d, want %d", len(c.grants.created), c.created)
			}
		})
	}
}

// TestPausedMalformedRuleID proves a pause lifts no decision whose rule id does not name a layer
// and a rule: such an id cannot show that no builtin rule decided.
func TestPausedMalformedRuleID(t *testing.T) {
	want := Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}
	for _, id := range []string{"", "builtin", "push-main", "/", "/push-main", "org/"} {
		for _, word := range []string{"auto", "ask", "blocked"} {
			req := request(decision(word, "self", "enforce", "interactive"))
			req.RuleID, req.Paused = id, true
			g := withGrant()
			if got := (Resolver{Grants: g, NativePrompt: claudeNative()}).Resolve(t.Context(), req); got != want {
				t.Errorf("rule id %q, %s:\n got  %+v\n want %+v", id, word, got, want)
			}
			if len(g.consumed)+len(g.created) != 0 {
				t.Errorf("rule id %q, %s: the grant store was touched", id, word)
			}
		}
	}
	for _, id := range []string{"org/push-main", "team:payments/push-main", "default/shell"} {
		req := request(decision("blocked", "", "enforce", "interactive"))
		req.RuleID, req.Paused = id, true
		if got := (Resolver{}).Resolve(t.Context(), req); got.Outcome != NoObjection {
			t.Errorf("rule id %q: %+v, want no_objection", id, got)
		}
	}
}

// TestInternalErrorFollowsFailureRule applies the table of guard-runtime §9.1 to every cause of
// an internal error in the resolution, a malformed decision as well as an I/O failure: it fails
// open only when on_error is allow and the session is interactive.
func TestInternalErrorFollowsFailureRule(t *testing.T) {
	ask := func(change func(*Request)) Request {
		r := request(decision("ask", "self", "enforce", "interactive"))
		change(&r)
		return r
	}
	causes := []struct {
		name   string
		req    Request
		grants GrantStore
	}{
		{"unknown decision word", ask(func(r *Request) { r.Decision = "bogus" }), withGrant()},
		{"empty decision word", ask(func(r *Request) { r.Decision = "" }), withGrant()},
		{"unknown route", ask(func(r *Request) { r.Route = "everyone" }), withGrant()},
		{"empty route", ask(func(r *Request) { r.Route = "" }), withGrant()},
		{"no fingerprint", ask(func(r *Request) { r.ActionFingerprint = "" }), withGrant()},
		{"no rule id", ask(func(r *Request) { r.RuleID = "" }), withGrant()},
		{"paused, malformed rule id", ask(func(r *Request) { r.RuleID, r.Paused = "push-main", true }), withGrant()},
		{"no grant store", ask(func(*Request) {}), nil},
		{"pending decision cannot be written", ask(func(*Request) {}), &fakeGrants{createErr: errors.New("disk full")}},
	}
	closed := Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}
	for _, c := range causes {
		if got := (Resolver{Grants: c.grants}).Resolve(t.Context(), c.req); got != closed {
			t.Errorf("%s, on_error block: %+v, want fail_closed", c.name, got)
		}
		c.req.OnErrorAllow = true
		if got, want := (Resolver{Grants: c.grants}).Resolve(t.Context(), c.req), (Result{Outcome: FailOpen, Resolution: ResolutionInternalError}); got != want {
			t.Errorf("%s, on_error allow: %+v, want fail_open", c.name, got)
		}
		c.req.SessionMode = "unattended"
		if got := (Resolver{Grants: c.grants}).Resolve(t.Context(), c.req); got.Outcome != FailClosed && got.Outcome != Deny {
			t.Errorf("%s, on_error allow, unattended: %+v, want a blocking outcome", c.name, got)
		}
	}
}

// TestMalformedDecisionFollowsOnError pins the failure rule of §9.1 for a decision the resolution
// cannot read: it is an internal error like any other, so it fails closed unless on_error is
// allow and the session is interactive.
func TestMalformedDecisionFollowsOnError(t *testing.T) {
	closed := Result{Outcome: FailClosed, Enforced: true, Resolution: ResolutionInternalError, Message: msgFail}
	open := Result{Outcome: FailOpen, Enforced: false, Resolution: ResolutionInternalError}
	tcs := []struct {
		name   string
		mutate func(*Request)
	}{
		{"empty decision word", func(r *Request) { r.Decision = "" }},
		{"unknown decision word", func(r *Request) { r.Decision = "bogus" }},
		{"empty route", func(r *Request) { r.Route = "" }},
		{"unknown route", func(r *Request) { r.Route = "everyone" }},
		{"no fingerprint", func(r *Request) { r.ActionFingerprint = "" }},
		{"no rule id", func(r *Request) { r.RuleID = "" }},
	}
	for _, c := range tcs {
		for _, session := range []string{"interactive", "unattended", ""} {
			for _, allow := range []bool{false, true} {
				req := request(decision("ask", "self", "enforce", session))
				req.OnErrorAllow = allow
				c.mutate(&req)
				want := closed
				if allow && session == "interactive" {
					want = open
				}
				// An unattended Ask(self) is denied before its fingerprint and rule id are read.
				if session != "interactive" && (req.ActionFingerprint == "" || req.RuleID == "") {
					want.Outcome, want.Resolution = Deny, ResolutionUnattendedBlocked
					want.Message = strings.Replace(msgUnattended, testRule, req.RuleID, 1)
				}
				if got := (Resolver{Grants: withGrant()}).Resolve(t.Context(), req); got != want {
					t.Errorf("%s, session %q, on_error allow %v:\n got  %+v\n want %+v", c.name, session, allow, got, want)
				}
			}
		}
	}
}

// TestPauseNeedsAQualifiedRule covers §12.4: a pause lifts the decision of a rule or default that
// a policy layer wrote, never one of a builtin rule, and a rule id that names no known layer
// cannot show which of the two it is, so it fails closed.
func TestPauseNeedsAQualifiedRule(t *testing.T) {
	tcs := []struct {
		rule string
		want Outcome
	}{
		{"org/push-main", NoObjection},
		{"system/push-main", NoObjection},
		{"team:web/push-main", NoObjection},
		{"repo/push-main", NoObjection},
		{"user/push-main", NoObjection},
		{"org/registry.github.get_*", NoObjection},
		{"default/shell.publish", NoObjection},
		{"builtin/guard-files-write", Deny},
		{"", FailClosed},
		{"push-main", FailClosed},
		{"builtin", FailClosed},
		{"Builtin/guard-files-write", FailClosed},
		{" builtin/guard-files-write", FailClosed},
		{"/push-main", FailClosed},
		{"org/", FailClosed},
		{"team:/push-main", FailClosed},
		{"team/push-main", FailClosed},
		{"other/push-main", FailClosed},
	}
	for _, c := range tcs {
		req := request(decision("blocked", "", "enforce", "interactive"))
		req.RuleID, req.Paused = c.rule, true
		if got := (Resolver{}).Resolve(t.Context(), req); got.Outcome != c.want {
			t.Errorf("paused, rule %q: %s, want %s", c.rule, got.Outcome, c.want)
		}
	}
}

// TestGrantRef proves the grant is looked up and created under K = hex(sha256(F "\n" R))[:32]
// with the fingerprint, the deciding rule and the event id (§4.4 step 2.2, SEC-29).
func TestGrantRef(t *testing.T) {
	g := &fakeGrants{dID: testDID}
	Resolver{Grants: g}.Resolve(t.Context(), request(decision("ask", "self", "enforce", "interactive")))
	want := GrantRef{Key: grantKey(testFP, testRule), Fingerprint: testFP, RuleID: testRule, EventID: testEvent}
	if len(g.consumed) != 1 || g.consumed[0] != want {
		t.Errorf("Consume calls = %+v, want [%+v]", g.consumed, want)
	}
	if len(g.created) != 1 || g.created[0] != want {
		t.Errorf("CreatePending calls = %+v, want [%+v]", g.created, want)
	}
}

// TestApproverRouteNeverNative is acceptance criterion 2: on Claude Code with a native prompt
// available, an approver-routed Ask on a device that is not enrolled is never ask_native.
func TestApproverRouteNeverNative(t *testing.T) {
	for _, mode := range []string{"default", "acceptEdits", "plan", "", "bypassPermissions"} {
		r := request(decision("ask", "approvers:security", "enforce", "interactive"))
		r.PermissionMode = mode
		got := Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: claudeNative()}.Resolve(t.Context(), r)
		if got.Outcome != DenyGrantNeeded {
			t.Errorf("mode %q: outcome %s, want %s", mode, got.Outcome, DenyGrantNeeded)
		}
	}
	r := request(decision("ask", "approvers:security", "enforce", "unattended"))
	got := Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: claudeNative()}.Resolve(t.Context(), r)
	if got.Outcome != Deny || got.Resolution != ResolutionUnattendedBlocked || got.Message != msgUnattended {
		t.Errorf("unattended: got %+v", got)
	}
}

// TestOutcomeRows checks the columns enforced and resolution of every row of §3.1, including
// the rows that only the approver path (part CBB) reaches.
func TestOutcomeRows(t *testing.T) {
	type row struct {
		outcome     Outcome
		decision    string
		enforced    bool
		resolutions []Resolution
	}
	rows := []row{
		{NoObjection, "auto", true, []Resolution{ResolutionNone}},
		{NoObjection, "ask", false, []Resolution{ResolutionNone}},
		{NoObjection, "blocked", false, []Resolution{ResolutionNone}},
		{PreApprove, "auto", true, []Resolution{ResolutionNone}},
		{AskNative, "ask", true, []Resolution{ResolutionNativePrompt}},
		{DenyGrantNeeded, "ask", true, []Resolution{ResolutionLocalGrantPending, ResolutionUnreachableAskSelf}},
		{AllowByGrant, "ask", true, []Resolution{ResolutionLocalGrant, ResolutionApproverApproved, ResolutionUnreachableAskSelf}},
		{DenyWaiting, "ask", true, []Resolution{ResolutionHoldElapsed}},
		{Deny, "blocked", true, []Resolution{
			ResolutionNone, ResolutionApproverDenied, ResolutionExpired, ResolutionLapsed,
			ResolutionUnreachableDenied, ResolutionUnattendedBlocked,
		}},
		{FailClosed, "ask", true, []Resolution{ResolutionInternalError}},
		{FailOpen, "blocked", false, []Resolution{ResolutionInternalError}},
	}
	for _, r := range rows {
		if got := OutcomeEnforced(r.outcome, r.decision); got != r.enforced {
			t.Errorf("OutcomeEnforced(%s, %s) = %v, want %v", r.outcome, r.decision, got, r.enforced)
		}
		if got := OutcomeResolutions(r.outcome); !slices.Equal(got, r.resolutions) {
			t.Errorf("OutcomeResolutions(%s) = %v, want %v", r.outcome, got, r.resolutions)
		}
	}
	if got := OutcomeResolutions("bogus"); got != nil {
		t.Errorf("OutcomeResolutions(bogus) = %v, want nil", got)
	}
	if OutcomeEnforced("bogus", "auto") != true {
		t.Error("an unknown outcome must count as enforced (fail closed)")
	}
}

// TestMessageTexts compares every message of §3.2 with its exact text.
func TestMessageTexts(t *testing.T) {
	at := time.Date(2026, 11, 24, 15, 7, 0, 0, time.FixedZone("CET", 3600))
	tcs := []struct {
		in   MessageInput
		want string
	}{
		{MessageInput{Situation: SituationBlocked, Reason: testReason, RuleID: testRule, Hint: testHint}, msgBlocked + " " + testHint},
		{MessageInput{Situation: SituationBlocked, Reason: testReason, RuleID: testRule}, msgBlocked},
		{MessageInput{Situation: SituationAskNative, Reason: testReason, RuleID: testRule}, msgAskNative},
		{MessageInput{Situation: SituationAskNative, Reason: testReason, RuleID: testRule, StaleHours: 30}, msgAskNative + msgStaleNote},
		{MessageInput{Situation: SituationGrantNeeded, Reason: testReason, RuleID: testRule, DecisionID: testDID}, msgGrant},
		{MessageInput{Situation: SituationGrantNeeded, Reason: testReason, RuleID: testRule, DecisionID: testDID, StaleHours: 30}, msgGrant + msgStaleNote},
		{
			MessageInput{Situation: SituationWaiting, RequestID: "r_1", Group: "security", At: at},
			"Secruna Guard: WAITING FOR APPROVAL — request r_1 was sent to security and expires at 14:07 UTC. Do not retry before the user confirms it was approved; then retry the same command once.",
		},
		{
			MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: "Use the staging bucket"},
			`Secruna Guard: DENIED by an approver (request r_1): "Use the staging bucket". Do not retry.`,
		},
		{
			MessageInput{Situation: SituationApproverDenied, RequestID: "r_1"},
			"Secruna Guard: DENIED by an approver (request r_1). Do not retry.",
		},
		{
			MessageInput{Situation: SituationExpired, RequestID: "r_1", TimeoutMinutes: 15},
			"Secruna Guard: DENIED — no approver answered within 15 minutes (request r_1).",
		},
		{
			MessageInput{Situation: SituationLapsed, RequestID: "r_1"},
			"Secruna Guard: DENIED — the approval for request r_1 was not used within its validity. Ask the user whether to request it again.",
		},
		{MessageInput{Situation: SituationUnreachable, RuleID: testRule}, msgUnreach},
		{
			MessageInput{Situation: SituationRevoked, RuleID: testRule},
			"Secruna Guard: DENIED — this device's enrolment was revoked, so approvals are unavailable (rule " + testRule + "). Tell the user.",
		},
		{
			MessageInput{Situation: SituationOutdated, RuleID: testRule},
			"Secruna Guard: DENIED — this secruna version is below the organisation's minimum, so approvals are unavailable (rule " + testRule + "). Tell the user to update secruna.",
		},
		{
			MessageInput{Situation: SituationEmergency, RuleID: testRule, At: at},
			"Secruna Guard: BLOCKED — approvals are suspended by your organisation until 14:07 UTC (rule " + testRule + "). Do not retry.",
		},
		{MessageInput{Situation: SituationUnattended, Reason: testReason, RuleID: testRule}, msgUnattended},
		{
			MessageInput{Situation: SituationStaleUnattended, StaleHours: 72},
			"Secruna Guard: BLOCKED — this device has not received its organisation's policy for more than 72 hours, so unattended runs are stopped (rule builtin/policy-stale). List it for the user in your report.",
		},
		{MessageInput{Situation: SituationFailClosed}, msgFail},
		{MessageInput{Situation: SituationPreApprove, RuleID: testRule}, "Secruna Guard: pre-approved by rule " + testRule + "."},
		{MessageInput{Situation: "bogus", Reason: testReason, RuleID: testRule}, msgFail},
	}
	for _, c := range tcs {
		if got := Message(nil, c.in); got != c.want {
			t.Errorf("Message(%s):\n got  %q\n want %q", c.in.Situation, got, c.want)
		}
	}
}

// allSituations lists every message situation, including documented divergences from §3.2.
func allSituations() []Situation {
	return []Situation{
		SituationBlocked, SituationAskNative, SituationGrantNeeded, SituationWaiting, SituationApproverDenied,
		SituationExpired, SituationLapsed, SituationUnreachable, SituationRevoked, SituationOutdated,
		SituationOutsideHours, SituationEmergency, SituationUnattended, SituationStaleUnattended, SituationFailClosed, SituationPreApprove,
	}
}

// TestMessageRedaction is acceptance criterion 4: a reason, an agent hint or an approver comment
// that contains the SEC-006 marker is rendered as [REDACTED:github_token] in every message that
// carries it, and the marker survives in none.
func TestMessageRedaction(t *testing.T) {
	reason := "Pushes with " + markerSecret + " in the command"
	wantReason := "Pushes with GITHUB_TOKEN=" + markerRedacted + " in the command"
	withReason := map[Situation]bool{
		SituationBlocked: true, SituationAskNative: true, SituationGrantNeeded: true, SituationUnattended: true,
	}
	// The other free texts, each with the only situation that renders it.
	wantOther := map[Situation]string{
		SituationBlocked:        "Do not retry. Hint GITHUB_TOKEN=" + markerRedacted,
		SituationApproverDenied: `: "Comment GITHUB_TOKEN=` + markerRedacted + `".`,
	}
	for _, s := range allSituations() {
		in := MessageInput{
			Situation: s, Reason: reason, RuleID: testRule, Hint: "Hint " + markerSecret, DecisionID: testDID,
			RequestID: "r_1", Group: "security", Comment: "Comment " + markerSecret, TimeoutMinutes: 5, StaleHours: 30,
		}
		got := Message(nil, in)
		if strings.Contains(got, markerRaw) {
			t.Errorf("%s: the secret survives: %q", s, got)
		}
		if withReason[s] && !strings.Contains(got, wantReason) {
			t.Errorf("%s: the reason is not rendered redacted: %q", s, got)
		}
		if want := wantOther[s]; !strings.Contains(got, want) {
			t.Errorf("%s: %q is missing: %q", s, want, got)
		}
		if want := "Hint GITHUB_TOKEN=" + markerRedacted; s == SituationBlocked && !strings.HasSuffix(got, " "+want) {
			t.Errorf("%s: the hint is not rendered redacted: %q", s, got)
		}
		if want := `"Comment GITHUB_TOKEN=` + markerRedacted + `"`; s == SituationApproverDenied && !strings.Contains(got, want) {
			t.Errorf("%s: the comment is not rendered redacted: %q", s, got)
		}
	}
	// End to end: the free texts are redacted on every path that renders them.
	enrolled := request(decision("ask", "approvers:security", "enforce", "interactive"))
	enrolled.Enrolled = true
	denied := func(context.Context, ApprovalQuery) ApprovalAnswer {
		return ApprovalAnswer{State: ApprovalDenied, RequestID: "r_1", Comment: "Comment " + markerSecret}
	}
	paths := []struct {
		name string
		req  Request
		r    Resolver
		want string
	}{
		{"blocked", request(decision("blocked", "", "enforce", "interactive")), Resolver{}, wantReason},
		{"blocked, hint", request(decision("blocked", "", "enforce", "interactive")), Resolver{}, wantOther[SituationBlocked]},
		{"approver denied, comment", enrolled, Resolver{Approvals: denied}, wantOther[SituationApproverDenied]},
		{"ask_native", request(decision("ask", "self", "enforce", "interactive")), Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: claudeNative()}, wantReason},
		{"deny_grant_needed", request(decision("ask", "self", "enforce", "interactive")), Resolver{Grants: &fakeGrants{dID: testDID}}, wantReason},
		{"unattended", request(decision("ask", "approvers:security", "enforce", "unattended")), Resolver{}, wantReason},
	}
	for _, p := range paths {
		p.req.Reason = reason
		p.req.AgentHint = "Hint " + markerSecret
		got := p.r.Resolve(t.Context(), p.req)
		if strings.Contains(got.Message, markerRaw) || !strings.Contains(got.Message, p.want) {
			t.Errorf("%s: message %q, want %q in it", p.name, got.Message, p.want)
		}
		if want := "Hint GITHUB_TOKEN=" + markerRedacted; p.name == "blocked" && !strings.HasSuffix(got.Message, " "+want) {
			t.Errorf("%s: the hint is not rendered redacted: %q", p.name, got.Message)
		}
	}
}

// TestMessageCap proves every message stays within 1,000 characters (§3.2), whatever the
// length of the substituted values.
func TestMessageCap(t *testing.T) {
	long := strings.Repeat("é", 3000)
	for _, s := range allSituations() {
		in := MessageInput{
			Situation: s, Reason: long, RuleID: long, Hint: long, DecisionID: long, RequestID: long,
			Group: long, Comment: long, TimeoutMinutes: 1 << 30, StaleHours: 1 << 30,
		}
		got := Message(nil, in)
		if n := utf8.RuneCountInString(got); n > maxMessage || !utf8.ValidString(got) {
			t.Errorf("%s: %d characters (valid UTF-8: %v)", s, n, utf8.ValidString(got))
		}
	}
}

// TestMessagesNeverSuggestSwitchingOff renders every situation and fails on the words of
// §3.2 (SG-3, SEC-40).
func TestMessagesNeverSuggestSwitchingOff(t *testing.T) {
	words := []string{"pause", "remove", "except", "trust", "logout", "--dangerously", "--yolo", "disableAllHooks"}
	for _, s := range allSituations() {
		for _, at := range []time.Time{{}, time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)} {
			got := strings.ToLower(Message(nil, MessageInput{Situation: s, Reason: testReason, RuleID: testRule, DecisionID: testDID, RequestID: "r_1", Group: "security", At: at}))
			for _, w := range words {
				if strings.Contains(got, strings.ToLower(w)) {
					t.Errorf("%s: message names %q: %q", s, w, got)
				}
			}
		}
	}
}

// TestNativePromptTableMatchesData proves DefaultNativePrompt is the native_prompt section of
// internal/guard/adapters/nativeprompt.yaml (guard-runtime §4.4, decision W5-38), so that a
// change of the data file that the code does not follow fails here.
func TestNativePromptTableMatchesData(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "adapters", "nativeprompt.yaml"))
	if err != nil {
		t.Fatalf("read the capability table: %v", err)
	}
	var doc struct {
		Schema       string `yaml:"schema"`
		NativePrompt []struct {
			Client          string    `yaml:"client"`
			Surface         string    `yaml:"surface"`
			Versions        string    `yaml:"versions"`
			Event           string    `yaml:"event"`
			PermissionModes []string  `yaml:"permission_modes"`
			RunModes        yaml.Node `yaml:"run_modes"`
		} `yaml:"native_prompt"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the capability table: %v", err)
	}
	if doc.Schema != "secruna.nativeprompt/v1" {
		t.Fatalf("schema = %q, want secruna.nativeprompt/v1", doc.Schema)
	}
	var want []NativePromptRow
	for _, r := range doc.NativePrompt {
		modes := r.PermissionModes
		if r.RunModes.Kind == yaml.ScalarNode {
			modes = append(modes, r.RunModes.Value)
		}
		for _, m := range r.RunModes.Content {
			modes = append(modes, m.Value)
		}
		want = append(want, NativePromptRow{Client: r.Client, Surface: r.Surface, Versions: r.Versions, Event: r.Event, PermissionModes: modes})
	}
	if got := DefaultNativePrompt(); !reflect.DeepEqual(got, want) {
		t.Errorf("DefaultNativePrompt() = %+v,\nwant the rows of nativeprompt.yaml %+v", got, want)
	}
}

// TestNativeAsk is native_ask(client, event, mode) of §4.4 over the shipped table: true only for
// a listed row; an unknown or unparsable version, surface or mode, an unlisted mode and every
// other client are false.
func TestNativeAsk(t *testing.T) {
	tcs := []struct {
		client, surface, version, event, mode string
		want                                  bool
	}{
		{"claude-code", "cli", "2.1.327", "PreToolUse", "default", true},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "default", true},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "acceptEdits", false},
		{"claude-code", "cli", "2.1.330", "PreToolUse", "acceptEdits", false},
		{"claude-code", "cli", "2.1.326", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.1.328", "PreToolUse", "default", false}, // between two observed versions
		{"claude-code", "cli", "2.1.329", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.1.330", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.1.332", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.2", "PreToolUse", "default", false},
		{"claude-code", "cli", "", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.1.331-beta", "PreToolUse", "default", false},
		{"claude-code", "", "2.1.331", "PreToolUse", "default", false},
		{"claude-code", "ide", "2.1.331", "PreToolUse", "default", false},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "", false},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "plan", false},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "dontAsk", false},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "bypassPermissions", false},
		{"claude-code", "cli", "2.1.331", "PreToolUse", "auto", false},
		{"claude-code", "cli", "2.1.331", "PostToolUse", "default", false},
		{"cursor", "ide", "3.0.0", "beforeShellExecution", "", false},
		{"codex", "cli", "0.172.0", "PreToolUse", "default", false},
	}
	for _, c := range tcs {
		req := Request{Client: c.client, Surface: c.surface, ClientVersion: c.version, Event: c.event, PermissionMode: c.mode}
		if got := nativeAsk(DefaultNativePrompt(), req); got != c.want {
			t.Errorf("native_ask(%s %s %s, %s, %q) = %v, want %v", c.client, c.surface, c.version, c.event, c.mode, got, c.want)
		}
	}
}

// TestNativeAskVersions covers the version constraints a row may carry; a malformed one never
// matches.
func TestNativeAskVersions(t *testing.T) {
	tcs := []struct {
		versions, version string
		want              bool
	}{
		{"any", "1.0", true},
		{"any", "", false},
		{"any", "x", false},
		{"2.1.331", "2.1.331", true},
		{"2.1.331", "2.1.331.0", true},
		{"2.1.331", "2.1.330", false},
		{"=2.1.331", "2.1.331", true},
		{">2.1", "2.1.1", true},
		{">2.1", "2.1", false},
		{"<3", "2.99", true},
		{"<3", "3.0", false},
		{">=1, <2", "1.5", true},
		{">=1, <2", "2", false},
		{"", "2.1.331", false},
		{"~>2.1", "2.1.331", false},
		{">=", "2.1.331", false},
		{">=1,", "1.5", false},
		{">=2.1.x", "2.1.331", false},
		{">=1", "-1", false},
		{">=1", "1..2", false},
	}
	for _, c := range tcs {
		rows := []NativePromptRow{{Client: "c", Surface: "any", Versions: c.versions, Event: "E", PermissionModes: []string{"any"}}}
		req := Request{Client: "c", Surface: "cli", ClientVersion: c.version, Event: "E"}
		if got := nativeAsk(rows, req); got != c.want {
			t.Errorf("versions %q, version %q: %v, want %v", c.versions, c.version, got, c.want)
		}
	}
}

// TestNativeAskAnyMode covers a row with permission mode "any" (§4.4): it matches a mode the
// hook cannot read, but never a Claude Code mode in which the client does not prompt a person,
// which §4.4 says is never listed.
func TestNativeAskAnyMode(t *testing.T) {
	rows := []NativePromptRow{{Client: "claude-code", Surface: "any", Versions: "any", Event: "PreToolUse", PermissionModes: []string{"any"}}}
	tcs := []struct {
		mode string
		want bool
	}{
		{"default", true},
		{"plan", true},
		{"", true},
		{"acceptEdits", false},
		{"auto", false},
		{"dontAsk", false},
		{"bypassPermissions", false},
	}
	for _, c := range tcs {
		req := Request{Client: "claude-code", Surface: "cli", ClientVersion: "2.1.331", Event: "PreToolUse", PermissionMode: c.mode}
		if got := nativeAsk(rows, req); got != c.want {
			t.Errorf("mode %q: native_ask = %v, want %v", c.mode, got, c.want)
		}
	}
	req := request(decision("ask", "self", "enforce", "interactive"))
	req.PermissionMode = "bypassPermissions"
	if got := (Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: rows}).Resolve(t.Context(), req); got.Outcome != DenyGrantNeeded {
		t.Errorf("bypassPermissions with an any row: %+v, want deny_grant_needed", got)
	}
}

// TestRedactionAtTheFieldCap puts the SEC-006 secret, with and without its key name, across the
// 200-character cap of a reason: the value is redacted before it is cut, so no prefix of the
// secret reaches the message. Cut first, the bare token would leave "ghs_Ab3dEf", which no
// pattern matches any more.
func TestRedactionAtTheFieldCap(t *testing.T) {
	for _, pad := range []string{"a", "é"} {
		for _, lead := range []string{"GITHUB_TOKEN=", " "} {
			// The secret starts 10 characters before the cap and ends after it.
			kept := strings.Repeat(pad, maxReason-10-len(lead)) + lead
			got := Message(nil, MessageInput{Situation: SituationBlocked, Reason: kept + markerRaw, RuleID: testRule})
			if strings.Contains(got, markerRaw[:4]) {
				t.Errorf("pad %q, lead %q: a prefix of the secret reaches the message: %q", pad, lead, got)
			}
			if want := strings.Replace(msgBlocked, testReason, kept, 1); got != want {
				t.Errorf("pad %q, lead %q:\n got  %q\n want %q", pad, lead, got, want)
			}
		}
	}
}

// TestCapChars exercises the defensive 1,000-character bound of §3.2 directly, because the
// field caps keep every rendered message below it.
func TestCapChars(t *testing.T) {
	long := strings.Repeat("é", maxMessage+500)
	got := capChars(long, maxMessage)
	if n := utf8.RuneCountInString(got); n != maxMessage || !utf8.ValidString(got) || !strings.HasPrefix(long, got) {
		t.Errorf("capChars: %d characters (valid UTF-8: %v), want the first %d", n, utf8.ValidString(got), maxMessage)
	}
	exact := strings.Repeat("é", maxMessage)
	if got := capChars(exact, maxMessage); got != exact {
		t.Error("capChars changed a text of exactly the cap")
	}
}

// TestResolveWithShippedTable runs the resolution with the shipped table: route self on Claude
// Code 2.1.331 in the default mode prompts natively; route approvers on a device that is not
// enrolled never does (acceptance criterion 2); an unknown client version gets the grant.
func TestResolveWithShippedTable(t *testing.T) {
	r := Resolver{Grants: &fakeGrants{dID: testDID}, NativePrompt: DefaultNativePrompt()}
	if got := r.Resolve(t.Context(), request(decision("ask", "self", "enforce", "interactive"))); got.Outcome != AskNative || got.Message != msgAskNative {
		t.Errorf("route self: %+v, want ask_native", got)
	}
	if got := r.Resolve(t.Context(), request(decision("ask", "approvers:security", "enforce", "interactive"))); got.Outcome != DenyGrantNeeded {
		t.Errorf("route approvers: %+v, want deny_grant_needed", got)
	}
	unknown := request(decision("ask", "self", "enforce", "interactive"))
	unknown.ClientVersion = ""
	if got := r.Resolve(t.Context(), unknown); got.Outcome != DenyGrantNeeded {
		t.Errorf("unknown version: %+v, want deny_grant_needed", got)
	}
}
