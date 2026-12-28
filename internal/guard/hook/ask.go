// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/secrets"
)

// GrantRef names the local grant of one action and one deciding rule (guard-runtime §4.4,
// §12.2, SEC-29): Key is K = hex(sha256(F "\n" R))[:32].
type GrantRef struct {
	Key         string
	Fingerprint string // F, the action fingerprint (version 1)
	RuleID      string // R, the qualified deciding rule id
	EventID     string // the id of the event that consumes or creates it
}

// GrantStore is the store of pending decisions and grants under state/grants/ (§12.2).
type GrantStore interface {
	// Consume consumes the unexpired grant of g whose fingerprint and rule equal g's, by an
	// atomic rename; false when there is none or a concurrent call consumed it first.
	Consume(ctx context.Context, g GrantRef) (bool, error)
	// CreatePending writes a pending decision for g and returns its d_id.
	CreatePending(ctx context.Context, g GrantRef) (string, error)
}

// NativePromptRow is one row of the capability table native_ask (§4.4, decision W5-38): a
// client, surface, version range and event in which a person was observed to answer the
// client's own prompt before the call ran, in the listed permission modes ("any" matches
// every mode, an unknown one too).
type NativePromptRow struct {
	Client          string
	Surface         string // cli, ide, ...; "any" matches every surface, an unknown one too
	Versions        string // "any", a version, or comma-separated constraints such as ">=2.1.327, <=2.1.331"
	Event           string
	PermissionModes []string
}

// DefaultNativePrompt returns the rows of native_prompt in internal/guard/adapters/nativeprompt.yaml
// (seeded from observed client runs, updated by the compatibility workflow). The file is outside this package,
// which cannot embed it, so the rows are repeated here; TestNativePromptTableMatchesData fails
// when the two differ. Each row names one observed version, never a range around it.
func DefaultNativePrompt() []NativePromptRow {
	return []NativePromptRow{
		{Client: "claude-code", Surface: "cli", Versions: "2.1.327", Event: "PreToolUse", PermissionModes: []string{"default"}},
		{Client: "claude-code", Surface: "cli", Versions: "2.1.331", Event: "PreToolUse", PermissionModes: []string{"default"}},
	}
}

// Resolver turns a decision into one outcome (§3.1) by the Ask resolution of §4.4.
type Resolver struct {
	// Grants is the local grant store; nil means no grant can be consumed or created, so an
	// Ask that needs one fails under the failure rule.
	Grants GrantStore
	// NativePrompt is the capability table; the pipeline sets DefaultNativePrompt(). Nil or
	// empty means no Ask resolves to the native prompt (the strict reading of §4.4).
	NativePrompt []NativePromptRow
	// Secrets is the redaction set of the messages; nil means the built-in set.
	Secrets *secrets.Set
	// Approvals reaches Control for an approver-routed Ask of an enrolled device; nil is
	// Control unreachable.
	Approvals ApprovalFunc
	// Extend moves the hook's own deadline to the given time after the hook started (the
	// approver deadline hold_s + 5 s, SEC-22); nil in tests.
	Extend func(time.Duration)
}

// Request is the decision of one hook call and the state the resolution reads. The decision
// fields are the members of secruna.decision/v1 (policy-language A.7) that the resolution
// needs; pkg/schema is not imported here because it pulls a JSON Schema validator onto the
// hook's fast-path import graph, which guard-runtime §2.1 rule 3 forbids (initorder_test.go).
type Request struct {
	Decision            string // auto, ask, blocked
	Mode                string // observe, enforce; the effective mode of the deciding rule
	Route               string // self, approvers:<group>; set for ask
	RuleID              string
	Reason              string
	ActionFingerprint   string
	SessionMode         string // interactive, unattended
	SkipNativePrompt    *bool
	UnattendedTransform *bool

	Client         string // claude-code, cursor, codex
	Surface        string // cli, ide, ...; "" when unknown
	ClientVersion  string // the client's version; "" when unknown, which matches no row of native_ask
	Event          string // the native event, for example PreToolUse
	PermissionMode string // the client's permission mode from the payload; "" when unknown
	EventID        string // the id of the guard.decision event
	AgentHint      string // the deciding rule's agent_hint
	Paused         bool   // a pause is active (§12.4)
	Enrolled       bool   // the device is enrolled with Control (P11)
	OnErrorAllow   bool   // on_error: allow at a layer that may set it (§9.1)
	StaleHours     int    // > 0: the policy is older than this many hours (SEC-159)

	// The resolved options of an approver route (policy-language A.3.1) and the call.
	HoldS         int       // 0: DefaultHold
	TimeoutS      int       // the request timeout
	GrantValidS   int       // 0: Control's default for the session
	OnUnreachable string    // deny, ask_self; anything else is deny
	PolicyHash    string    // the hash of the evaluated policy
	Started       time.Time // when the hook started
	// The call and the rule options an approver request carries (Control refuses a creation without the first four).
	BundleVersion     int      // the version of the bundle that decided; 0 when the policy is local
	SessionID         string   // the client's session id
	Kind              string   // the action kind (shell, file_write, ...)
	NativeTool        string   // the client's tool name (Bash, Write, ...)
	TwoPerson         bool     // the rule's two_person
	AllowSelfApproval bool     // the rule's allow_self_approval
	Bind              BindFunc // the content bindings of the action (§4.6), Binder(action, env); called by the approvals client only
}

// Resolve returns the one outcome of req (§3.1, §4.4 steps 1, 2 and 3.1). Unknown decision
// words, routes, modes and session modes take the strict reading: an unknown mode is enforce,
// an unknown session is unattended, an unknown word or route is an internal error.
func (r Resolver) Resolve(ctx context.Context, req Request) Result {
	session := req.SessionMode
	if session != string(ModeInteractive) {
		session = string(ModeUnattended)
	}

	// Step 1: observe, or paused and not decided by a builtin rule (qualified id builtin/<id>,
	// policy-language A.7). A paused decision whose rule id names no known layer or whose word is
	// unknown cannot show that no builtin rule decided it, so it is an internal error, not a pause.
	if req.Mode == "observe" {
		return Result{Outcome: NoObjection, Enforced: OutcomeEnforced(NoObjection, req.Decision), Resolution: ResolutionNone}
	}

	if req.Paused {
		if !qualifiedRule(req.RuleID) || !slices.Contains([]string{"auto", "ask", "blocked"}, req.Decision) {
			return internalError(session, req.OnErrorAllow)
		}

		if !strings.HasPrefix(req.RuleID, "builtin/") {
			return Result{Outcome: NoObjection, Enforced: OutcomeEnforced(NoObjection, req.Decision), Resolution: ResolutionNone}
		}
	}

	msg := MessageInput{Reason: req.Reason, RuleID: req.RuleID, Hint: req.AgentHint}

	switch req.Decision {
	case "auto":
		if req.SkipNativePrompt != nil && *req.SkipNativePrompt {
			msg.Situation = SituationPreApprove
			return Result{Outcome: PreApprove, Enforced: true, Resolution: ResolutionNone, Message: Message(r.Secrets, msg)}
		}

		return Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone}
	case "blocked":
		// The transform exists only in unattended sessions (policy-language A.4.3); a record that
		// carries it in an interactive one is a plain block, whose text claims no missing person.
		if req.UnattendedTransform != nil && *req.UnattendedTransform && session == string(ModeUnattended) {
			return r.unattended(msg)
		}

		msg.Situation = SituationBlocked
		return Result{Outcome: Deny, Enforced: true, Resolution: ResolutionNone, Message: Message(r.Secrets, msg)}
	case "ask":
		return r.ask(ctx, req, session, msg)
	}

	return internalError(session, req.OnErrorAllow)
}

// qualifiedRule reports whether id is <qualifier>/<id> with a qualifier that evaluation writes
// (policy-language A.7): a layer, team:<name>, builtin, or default for a default key.
func qualifiedRule(id string) bool {
	qualifier, name, _ := strings.Cut(id, "/")
	if name == "" {
		return false
	}

	if team, ok := strings.CutPrefix(qualifier, "team:"); ok {
		return team != ""
	}

	return slices.Contains([]string{"builtin", "default", "org", "system", "repo", "user"}, qualifier)
}

// ask is steps 2 and 3.1 of the algorithm of §4.4.
func (r Resolver) ask(ctx context.Context, req Request, session string, msg MessageInput) Result {
	group, approvers := strings.CutPrefix(req.Route, "approvers:")

	switch {
	case req.Route == "self" && session == string(ModeUnattended):
		return r.unattended(msg) // step 2.1
	case req.Route == "self":
		return r.local(ctx, req, session, msg, true)
	case !approvers || group == "":
		return internalError(session, req.OnErrorAllow)
	case req.Enrolled:
		return r.approver(ctx, req, session, msg, group) // steps 3.2 to 3.7
	case session == string(ModeUnattended):
		return r.unattended(msg) // step 3.1, unattended
	}

	return r.local(ctx, req, session, msg, false) // step 3.1, interactive: step 2.2, never the native prompt
}

// approver is steps 3.2 to 3.7: the request to Control, bound to F and R through K, and the
// outcome of its answer. It never offers the native prompt: the requester would approve their
// own request (§4.4 interpretation). An unknown answer is an internal error.
func (r Resolver) approver(ctx context.Context, req Request, session string, msg MessageInput, group string) (res Result) {
	if req.ActionFingerprint == "" || req.RuleID == "" {
		return internalError(session, req.OnErrorAllow)
	}

	hold := req.HoldS
	if hold <= 0 {
		hold = DefaultHold
	}

	if r.Extend != nil {
		r.Extend(time.Duration(hold+5) * time.Second) // the approver deadline (brief G1, SEC-22)
	}

	ans := ApprovalAnswer{State: ApprovalUnreachable}
	if r.Approvals != nil {
		ans = r.Approvals(ctx, ApprovalQuery{
			Key: grantKeyOf(req.ActionFingerprint, req.RuleID), Fingerprint: req.ActionFingerprint, RuleID: req.RuleID, Group: group,
			Reason: req.Reason, PolicyHash: req.PolicyHash, SessionMode: session, Client: req.Client, EventID: req.EventID,
			TimeoutS: req.TimeoutS, HoldS: hold, GrantValidS: req.GrantValidS, Started: req.Started, Bind: req.Bind,
			BundleVersion: req.BundleVersion, SessionID: req.SessionID, ClientVersion: req.ClientVersion, PermissionMode: req.PermissionMode, Kind: req.Kind,
			NativeTool: req.NativeTool, TwoPerson: req.TwoPerson, AllowSelfApproval: req.AllowSelfApproval,
		})
	}

	defer func() { res.Mismatch = ans.Mismatch }()

	msg.RequestID, msg.Group, msg.Comment = ans.RequestID, group, ans.Comment
	deny := func(s Situation, res Resolution) Result {
		msg.Situation = s
		return Result{Outcome: Deny, Enforced: true, Resolution: res, Message: Message(r.Secrets, msg)}
	}

	switch ans.State {
	case ApprovalAllowed:
		return Result{Outcome: AllowByGrant, Enforced: true, Resolution: ResolutionApproverApproved}
	case ApprovalDenied:
		return deny(SituationApproverDenied, ResolutionApproverDenied)
	case ApprovalExpired:
		msg.TimeoutMinutes = req.TimeoutS / 60
		if msg.TimeoutMinutes <= 0 {
			msg.TimeoutMinutes = 30
		}
		return deny(SituationExpired, ResolutionExpired)
	case ApprovalLapsed:
		return deny(SituationLapsed, ResolutionLapsed)
	case ApprovalWaiting:
		msg.Situation, msg.At = SituationWaiting, ans.ExpiresAt
		return Result{Outcome: DenyWaiting, Enforced: true, Resolution: ResolutionHoldElapsed, Message: Message(r.Secrets, msg)}
	case ApprovalRevoked:
		return deny(SituationRevoked, ResolutionUnreachableDenied)
	case ApprovalOutdated:
		return deny(SituationOutdated, ResolutionUnreachableDenied)
	case ApprovalOutsideHours:
		msg.At = ans.Until
		return deny(SituationOutsideHours, ResolutionUnreachableDenied)
	case ApprovalEmergency:
		msg.At = ans.Until
		return deny(SituationEmergency, ResolutionNone) // a block by the organisation, not an unreachable approver
	case ApprovalRefused: // Control answered with a refusal: not step 3.6, so never ask_self
		return deny(SituationUnreachable, ResolutionUnreachableDenied)
	case ApprovalUnreachable: // step 3.6
		if req.OnUnreachable == "ask_self" && session == string(ModeInteractive) {
			res = r.local(ctx, req, session, msg, false)
			if res.Resolution != ResolutionInternalError {
				res.Resolution = ResolutionUnreachableAskSelf // the record shows that no approver decided
			}
			return res
		}
		return deny(SituationUnreachable, ResolutionUnreachableDenied)
	}

	return internalError(session, req.OnErrorAllow)
}

// grantKeyOf is K = hex(sha256(F "\n" R))[:32] (§4.4).
func grantKeyOf(fingerprint, ruleID string) string {
	sum := sha256.Sum256([]byte(fingerprint + "\n" + ruleID))
	return hex.EncodeToString(sum[:])[:32]
}

// local is steps 2.2 to 2.4: consume a matching grant, else the native prompt where the table
// lists it and native is true, else a pending decision.
func (r Resolver) local(ctx context.Context, req Request, session string, msg MessageInput, native bool) Result {
	if req.ActionFingerprint == "" || req.RuleID == "" {
		return internalError(session, req.OnErrorAllow)
	}

	ref := GrantRef{Key: grantKeyOf(req.ActionFingerprint, req.RuleID), Fingerprint: req.ActionFingerprint, RuleID: req.RuleID, EventID: req.EventID}

	// An unreadable grant store is no grant (§9.2, state_unreadable).
	if r.Grants != nil {
		if ok, err := r.Grants.Consume(ctx, ref); err == nil && ok {
			return Result{Outcome: AllowByGrant, Enforced: true, Resolution: ResolutionLocalGrant}
		}
	}

	msg.StaleHours = req.StaleHours

	if native && nativeAsk(r.NativePrompt, req) {
		msg.Situation = SituationAskNative
		return Result{Outcome: AskNative, Enforced: true, Resolution: ResolutionNativePrompt, Message: Message(r.Secrets, msg)}
	}

	if r.Grants == nil {
		return internalError(session, req.OnErrorAllow)
	}

	did, err := r.Grants.CreatePending(ctx, ref)
	if err != nil || did == "" {
		return internalError(session, req.OnErrorAllow)
	}

	msg.Situation, msg.DecisionID = SituationGrantNeeded, did

	return Result{
		Outcome: DenyGrantNeeded, Enforced: true, Resolution: ResolutionLocalGrantPending, DecisionID: did,
		Message: Message(r.Secrets, msg),
	}
}

// unattended is the deny of an Ask that no person can answer (§4.4 steps 2.1 and 3.1).
func (r Resolver) unattended(msg MessageInput) Result {
	msg.Situation = SituationUnattended
	return Result{Outcome: Deny, Enforced: true, Resolution: ResolutionUnattendedBlocked, Message: Message(r.Secrets, msg)}
}

// neverNative reports the Claude Code permission modes that §4.4 never lists: the client does
// not prompt a person in them, so not even a row with mode "any" matches them.
func neverNative(client, mode string) bool {
	switch mode {
	case "acceptEdits", "auto", "dontAsk", "bypassPermissions":
		return client == "claude-code"
	}

	return false
}

// nativeAsk is native_ask(client, event, mode) of §4.4 for the client, surface and version of
// req: true only for a listed row. An unknown surface matches only "any"; an unknown or
// unparsable version, and a malformed range, match nothing.
func nativeAsk(rows []NativePromptRow, req Request) bool {
	if neverNative(req.Client, req.PermissionMode) {
		return false
	}

	for _, row := range rows {
		if row.Client != req.Client || row.Event != req.Event {
			continue
		}

		if row.Surface != "any" && (req.Surface == "" || row.Surface != req.Surface) {
			continue
		}

		mode := slices.Contains(row.PermissionModes, "any") ||
			(req.PermissionMode != "" && slices.Contains(row.PermissionModes, req.PermissionMode))
		if mode && inVersions(row.Versions, req.ClientVersion) {
			return true
		}
	}

	return false
}

// inVersions reports whether version satisfies every comma-separated constraint of versions
// (operators >=, <=, >, <, = or none; dotted numeric versions, missing parts are 0). "any"
// matches every parsable version.
func inVersions(versions, version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return false
	}

	if versions == "any" {
		return true
	}

	for c := range strings.SplitSeq(versions, ",") {
		c = strings.TrimSpace(c)
		op := strings.TrimRight(c[:len(c)-len(strings.TrimLeft(c, "<>="))], " ")

		want, ok := parseVersion(strings.TrimSpace(c[len(op):]))
		if !ok {
			return false
		}

		cmp := slices.Compare(pad(v, len(want)), pad(want, len(v)))

		switch op {
		case ">=":
			ok = cmp >= 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case "<":
			ok = cmp < 0
		case "=", "":
			ok = cmp == 0
		default:
			ok = false
		}

		if !ok {
			return false
		}
	}

	return true
}

// parseVersion parses a dotted numeric version of at most eight parts.
func parseVersion(s string) ([]int, bool) {
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > 8 {
		return nil, false
	}

	out := make([]int, len(parts))

	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || len(p) > 9 || p[0] == '+' {
			return nil, false
		}

		out[i] = n
	}

	return out, true
}

// pad returns v extended with zeros to at least n parts.
func pad(v []int, n int) []int {
	for len(v) < n {
		v = append(v, 0)
	}

	return v
}
