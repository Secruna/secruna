// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/schema"
)

// The answers of the approver route (guard-runtime §4.4 step 3). The hook maps each to its
// outcome and message (§3.1, §3.2); an unknown answer fails closed there.
const (
	ApprovalAllowed      = "allowed"       // approved and consumed by this call: allow_by_grant
	ApprovalDenied       = "denied"        // an approver denied: deny (approver_denied)
	ApprovalExpired      = "expired"       // no decision before the timeout: deny (expired)
	ApprovalLapsed       = "lapsed"        // approval.lapsed or approval.consumed: deny (lapsed)
	ApprovalWaiting      = "waiting"       // still pending when the hold elapsed: deny_waiting
	ApprovalUnreachable  = "unreachable"   // no usable answer from Control: the rule's on_unreachable
	ApprovalRevoked      = "revoked"       // 403 device.revoked
	ApprovalOutdated     = "outdated"      // 403 device.outdated
	ApprovalOutsideHours = "outside_hours" // 409 approval.outside_hours
	ApprovalEmergency    = "emergency"     // 409 approval.emergency_blocked
	ApprovalRefused      = "refused"       // Control answered with a refusal: deny, never on_unreachable
)

// ApprovalQuery is one approver-routed Ask. The hook declares a type with the same fields, so
// that a value converts between the two without the hook importing this package (net/http).
type ApprovalQuery struct {
	Key         string    // K = hex(sha256(F "\n" R))[:32]; names state/approvals/K.json
	Fingerprint string    // F; the request and the grant are bound to it
	RuleID      string    // R, the qualified deciding rule id
	Group       string    // the approver group of the route
	Reason      string    // the rule's reason, for the card
	PolicyHash  string    // the hash of the evaluated policy
	SessionMode string    // interactive, unattended
	Client      string    // claude-code, cursor, codex
	EventID     string    // the id of the guard.decision event of this call
	TimeoutS    int       // the request timeout of the rule
	HoldS       int       // the hold of the rule; 0 is the default 90
	GrantValidS int       // the grant validity of the rule; 0 lets Control choose
	Started     time.Time // when the hook started; the hold is counted from it
	// The call and the rule options Control requires on the creation (control-plane §9.1): the version of the
	// bundle that decided, the client's session id, client version, the action kind and native tool, and the
	// rule's two_person and allow_self_approval, which Control applies only as the device states them.
	BundleVersion     int
	SessionID         string
	ClientVersion     string
	PermissionMode    string // the client's permission mode, for the card; "" when the client has none
	Kind              string
	NativeTool        string
	TwoPerson         bool
	AllowSelfApproval bool
	// Bind computes the content bindings of the action from the state of the device now (§4.6):
	// the version-2 fingerprint F2, the digest of the bindings, the bindings, and the names of
	// the set variables for the card. Nil, or an error, means that no request can be created.
	Bind func() (fingerprint, digest string, bindings schema.Bindings, envNames []string, err error)
}

// ApprovalAnswer is the result of one approver-routed Ask.
type ApprovalAnswer struct {
	State     string    // one of the Approval constants
	RequestID string    // the display id (r_…) of the request
	Comment   string    // the approver's comment (denied), redacted by Control
	ExpiresAt time.Time // when the pending request expires (waiting)
	Until     time.Time // the end of the emergency suspension (emergency)
	// Mismatch is the approved request that was not consumed because the bindings had changed (§4.4
	// step 3.5), for the guard.decision record; State is the answer of the request that replaced it.
	Mismatch *schema.Approval
}

// Approvals is the approvals client of guard-runtime §14.6 and step 3 of the Ask resolution of §4.4.
type Approvals struct {
	GuardVersion string // supplied by OpenApprovals; absent or unknown counts as below the organisation's minimum
	Client       *Client
	Home         string
	Now          func() time.Time
	Sleep        func(context.Context, time.Duration) // the pause after a failed wait; nil uses a timer
	Jitter       func() float64                       // in [0, 1), spreads that pause; nil is the whole pause
	NewUUID      func() string                        // the Idempotency-Key of a new request
}

// approvalRecord is state/approvals/K.json: the request of one action and one deciding rule.
// The Idempotency-Key is written before the first create attempt (§14.6). F2, the bindings and
// their digest are those of the moment the request was made (§4.4 step 3.3); a retried create
// sends them again, and the consumption compares them with the state of that moment (step 3.5).
type approvalRecord struct {
	IdempotencyKey string          `json:"idempotency_key"`
	ID             string          `json:"request_id,omitempty"` // secruna logout cancels by it
	Group          string          `json:"group"`                // the group that was asked
	DisplayID      string          `json:"display_id,omitempty"`
	Fingerprint    string          `json:"fingerprint"`
	RuleID         string          `json:"rule_id"`
	ExpiresAt      string          `json:"expires_at,omitempty"`
	F2             string          `json:"fingerprint_v2"`
	Digest         string          `json:"bindings_sha256"`
	Bindings       schema.Bindings `json:"bindings"`
	EnvNames       []string        `json:"env_names"`
}

// approvalView is the request as create and wait return it (§14.6).
type approvalView struct {
	ID        string  `json:"id"`
	DisplayID string  `json:"display_id"`
	State     string  `json:"state"`
	Comment   *string `json:"comment"`
	ExpiresAt string  `json:"expires_at"`
}

// matches reports whether s matches pattern. The patterns are compiled at use: a package-level
// regexp is start-up work of every hook call (guard-runtime §2.1 rule 3).
func matches(pattern, s string) bool { return regexp.MustCompile(pattern).MatchString(s) }

const (
	approvalKey     = `^[0-9a-f]{32}$`
	approvalID      = `^apr_[0-9a-hjkmnp-tv-z]{26}$`
	approvalDisplay = `^r_[0-9A-Za-z]{1,32}$`
	approvalUUID    = `^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	approvalHash    = `^sha256:[0-9a-f]{64}$`
)

// unreachable is the answer when Control gave no usable reply: the rule's on_unreachable decides.
func unreachable() ApprovalAnswer { return ApprovalAnswer{State: ApprovalUnreachable} }

// unbound is the answer when the bindings of the action cannot be computed (no binder, an error,
// a malformed result): a refusal, never unreachable. Control may be reachable, and the agent can
// cause the failure, so the rule's on_unreachable (ask_self) must not hand the decision to the
// requester (step 3.6 applies only when Control cannot be reached; FR-4.6 self-approval).
func unbound(requestID string) ApprovalAnswer {
	return ApprovalAnswer{State: ApprovalRefused, RequestID: requestID}
}

// Resolve runs steps 3.2 to 3.7 of §4.4 for q: reuse the stored request of the same action and
// rule, else create one; hold until it is decided or hold_s elapsed; consume an approval. Every
// failure ends in a refusing answer; nothing here answers "allowed" without a 200 from consume.
func (a Approvals) Resolve(ctx context.Context, q ApprovalQuery) ApprovalAnswer {
	held, err := ReadHeld(ctx, a.Home)
	if err != nil {
		return ApprovalAnswer{State: ApprovalRefused}
	}
	if held.Membership != nil && held.Membership.Settings.RefuseApprovalsBelowMin {
		below, err := BelowGuardMinimum(a.GuardVersion, held.Membership.Settings.MinGuardVersion)
		if err != nil {
			return ApprovalAnswer{State: ApprovalRefused}
		}
		if below {
			return ApprovalAnswer{State: ApprovalOutdated}
		}
	}
	// The emergency switch (FR-4.17) blocks the approver route locally until the stated time, without a
	// request; a time that cannot be read refuses.
	if held.Membership != nil && held.Membership.Settings.EmergencyBlockedUntil != "" {
		until, err := time.Parse(time.RFC3339Nano, held.Membership.Settings.EmergencyBlockedUntil)
		if err != nil || a.Now == nil {
			return ApprovalAnswer{State: ApprovalRefused}
		}
		if a.Now().Before(until) {
			return ApprovalAnswer{State: ApprovalEmergency, Until: until}
		}
	}

	if a.Client == nil || a.Now == nil || a.NewUUID == nil || !matches(approvalKey, q.Key) || q.Fingerprint == "" || q.RuleID == "" || q.Group == "" {
		return unreachable()
	}
	if q.Bind == nil {
		return unbound("")
	}
	var mismatch *schema.Approval
	for try, creates := 0, 0; try < 3 && creates < 2; try++ { // a mismatch at consume creates one new request
		rec, v, ans, ok := a.request(ctx, q)
		if ok && v.State == "" { // a stored request: step 3.2
			v, ans, ok = a.wait(ctx, q, rec, 0)
			if ok && v.State != "approved" && v.State != "pending" {
				a.drop(ctx, q, rec)
				continue
			}
		} else if ok {
			creates++
			a.prune(ctx, q)
		}
		restart := false
		if ok {
			ans, restart = a.settle(ctx, q, rec, v)
		}
		if ans.Mismatch != nil {
			mismatch = ans.Mismatch
		}
		if !restart {
			ans.Mismatch = mismatch
			return ans
		}
		a.drop(ctx, q, rec)
	}
	// Control answered twice that the request is gone or bound to another action: a refusal, not
	// unreachability, so the rule's on_unreachable does not apply.
	return ApprovalAnswer{State: ApprovalRefused, Mismatch: mismatch}
}

// request returns the stored request of q with an empty view, or creates one (step 3.3), under the
// lock of its key: concurrent hooks of one action and rule share one request. The lock is not held
// during the hold. Without the lock nothing is created, and the answer is a refusal: the agent can
// cause the contention, so ask_self must not follow from it.
func (a Approvals) request(ctx context.Context, q ApprovalQuery) (*approvalRecord, approvalView, ApprovalAnswer, bool) {
	none := approvalView{}
	lock, err := a.lock(ctx, q, q.Key, createLockBudget)
	if err != nil {
		return nil, none, ApprovalAnswer{State: ApprovalRefused}, false
	}
	defer func() { _ = lock.Release() }()
	rec := a.load(ctx, q)
	if rec != nil && rec.Group != q.Group { // the policy asks another group now: the former one releases nothing
		a.remove(q.Key)
		if matches(approvalID, rec.ID) {
			_, _, _ = a.call(ctx, q, cancelLimit, "POST", "/v1/device/approvals/"+rec.ID+"/cancel", ApprovalCancel{Reason: "superseded"}, "")
		}
		rec = nil
	}
	if rec != nil && rec.ID != "" {
		return rec, none, ApprovalAnswer{}, true
	}
	fresh := rec == nil
	if fresh {
		rec = &approvalRecord{IdempotencyKey: a.NewUUID(), Group: q.Group, Fingerprint: q.Fingerprint, RuleID: q.RuleID}
		// The bindings and F2 of this moment; without them no request.
		if rec.F2, rec.Digest, rec.Bindings, rec.EnvNames, err = q.Bind(); err != nil || !matches(approvalHash, rec.F2) || !matches(approvalHash, rec.Digest) {
			return nil, none, unbound(""), false
		}
		if !matches(approvalUUID, rec.IdempotencyKey) || a.save(ctx, q.Key, rec) != nil {
			return nil, none, unreachable(), false
		}
	}
	v, ans, answered, ok := a.create(ctx, q, rec)
	if !ok {
		// A record without an id outlives a failed create only when the first attempt with its
		// key got no answer: the request may exist, and the next call asks once more with the
		// same key. After an answer, or on that one retry, the key is dropped, so a refusal
		// that Control keeps for the key never sticks to the action.
		if answered || !fresh {
			a.remove(q.Key)
		}
		return nil, none, ans, false
	}
	rec.ID, rec.DisplayID, rec.ExpiresAt = v.ID, v.DisplayID, v.ExpiresAt
	if a.save(ctx, q.Key, rec) != nil {
		return nil, none, unreachable(), false
	}
	return rec, v, ApprovalAnswer{}, true
}

const (
	cancelLimit      = 2 * time.Second // the total time of the cancellation of a superseded request
	createLockBudget = 8 * time.Second // longer than a cancellation and a create of the holder
	approvalKept     = 24 * time.Hour  // longer than any request and its grant (at most 4 h and 15 min)
)

// lock takes the lock of key, within budget and the end of the approver path. Keys share the lock
// files by their first two digits, so there are at most 256 and none is ever removed.
func (a Approvals) lock(ctx context.Context, q ApprovalQuery, key string, budget time.Duration) (*fslock.Lock, error) {
	limit := q.Started.Add(holdOf(q) + holdGrace).Sub(a.Now())
	if limit <= 0 {
		return nil, context.DeadlineExceeded
	}
	dir := filepath.Join(a.Home, "state", "approvals")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("controlclient: approvals directory unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return fslock.Acquire(ctx, filepath.Join(dir, "."+key[:2]+".lock"), fslock.Options{
		Budget: min(budget, limit), Sleep: func(d time.Duration) { a.pause(ctx, d) },
	})
}

// drop removes the record of a request that has ended, unless another call has replaced it since.
// Without the lock the file stays: the next call finds the request ended and drops it.
func (a Approvals) drop(ctx context.Context, q ApprovalQuery, rec *approvalRecord) {
	lock, err := a.lock(ctx, q, q.Key, fslock.DefaultBudget)
	if err != nil {
		return
	}
	defer func() { _ = lock.Release() }()
	if held := a.load(ctx, q); held != nil && held.IdempotencyKey == rec.IdempotencyKey {
		a.remove(q.Key)
	}
}

// prune removes the records, and the temporary files of interrupted writes, that no call has
// touched for approvalKept. It looks at no more than 1,024 files; a held lock skips its file.
func (a Approvals) prune(ctx context.Context, q ApprovalQuery) {
	dir := filepath.Join(a.Home, "state", "approvals")
	names, _ := fs.Glob(os.DirFS(dir), "[0-9a-f][0-9a-f]*.json*")
	for _, name := range names[:min(len(names), 1024)] {
		lock, err := a.lock(ctx, q, name, time.Nanosecond)
		if err != nil {
			continue
		}
		path := filepath.Join(dir, name)
		if info, err := os.Lstat(path); err == nil && a.Now().Sub(info.ModTime()) > approvalKept {
			_ = os.Remove(path)
		}
		_ = lock.Release()
	}
}

// settle continues from a known state of the request: approved is consumed, pending is held,
// the final states end the request. restart asks for a new request (fingerprint mismatch, or a
// request Control no longer knows).
func (a Approvals) settle(ctx context.Context, q ApprovalQuery, rec *approvalRecord, v approvalView) (ApprovalAnswer, bool) {
	switch v.State {
	case "gone":
		return unreachable(), true
	case "approved":
		return a.consume(ctx, q, rec)
	case "pending":
		return a.hold(ctx, q, rec)
	case "denied":
		a.drop(ctx, q, rec)
		ans := ApprovalAnswer{State: ApprovalDenied, RequestID: rec.DisplayID}
		if v.Comment != nil {
			ans.Comment = *v.Comment
		}
		return ans, false
	case "expired":
		a.drop(ctx, q, rec)
		return ApprovalAnswer{State: ApprovalExpired, RequestID: rec.DisplayID}, false
	case "lapsed", "consumed", "cancelled":
		a.drop(ctx, q, rec)
		return ApprovalAnswer{State: ApprovalLapsed, RequestID: rec.DisplayID}, false
	}
	return unreachable(), false
}

// hold is step 3.4: long polls of at most 25 s until the request is decided or hold_s elapsed
// since the hook started. Without one answer during the hold, Control is unreachable (step 3.6).
func (a Approvals) hold(ctx context.Context, q ApprovalQuery, rec *approvalRecord) (ApprovalAnswer, bool) {
	deadline := q.Started.Add(holdOf(q))
	tried, reached := false, false
	for {
		remaining := deadline.Sub(a.Now())
		if remaining <= 0 || ctx.Err() != nil {
			if tried && !reached {
				return unreachable(), false
			}
			expires, _ := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
			return ApprovalAnswer{State: ApprovalWaiting, RequestID: rec.DisplayID, ExpiresAt: expires}, false
		}
		tried = true
		v, ans, ok := a.wait(ctx, q, rec, min(25, int(math.Ceil(remaining.Seconds()))))
		if !ok {
			if ans.State != ApprovalUnreachable {
				return ans, false
			}
			d := time.Second
			if a.Jitter != nil { // U(0.5, 1.0) s: devices do not return together when Control recovers
				d = time.Duration((0.5 + a.Jitter()/2) * float64(time.Second))
			}
			a.pause(ctx, min(d, deadline.Sub(a.Now())))
			continue
		}
		reached = true
		if v.State != "pending" {
			return a.settle(ctx, q, rec, v)
		}
	}
}

// consumeLimit is the total time of one consume call.
const consumeLimit = 5 * time.Second

// consume is step 3.5 with F2, the bindings digest and the rule id the request was created for.
// An approval that arrives too late for a whole consume call before the end of the approver path
// is left for the retry (waiting): a consume that Control accepts after the hook gave up would
// use the grant up while the action is denied. Otherwise the bindings are computed again first:
// when they differ from those of the request, or cannot be computed, the grant is not consumed
// and a new request is made for the state of now.
func (a Approvals) consume(ctx context.Context, q ApprovalQuery, rec *approvalRecord) (ApprovalAnswer, bool) {
	if q.Started.Add(holdOf(q)+holdGrace).Sub(a.Now()) < consumeLimit {
		expires, _ := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
		return ApprovalAnswer{State: ApprovalWaiting, RequestID: rec.DisplayID, ExpiresAt: expires}, false
	}
	f2, digest, bindings, _, err := q.Bind()
	if err != nil || !matches(approvalHash, f2) || !matches(approvalHash, digest) {
		return unbound(rec.DisplayID), false // the grant stays unconsumed; no new request either
	}
	mismatch := ApprovalAnswer{State: ApprovalUnreachable, Mismatch: &schema.Approval{
		RequestID: rec.ID, State: "approved", ChangedBindings: changedBindings(rec.Bindings, bindings), FingerprintVersion: 2,
	}}
	if f2 != rec.F2 || digest != rec.Digest {
		return mismatch, true
	}
	body := ApprovalConsume{
		ActionFingerprint: rec.F2, FingerprintVersion: 2, BindingsSHA256: rec.Digest,
		RuleID: q.RuleID, LocalEventID: q.EventID,
	}
	status, data, err := a.call(ctx, q, consumeLimit, "POST", "/v1/device/approvals/"+rec.ID+"/consume", body, "")
	if err != nil {
		return failed(err), false
	}
	if status == 200 {
		var v approvalView
		if !boundedJSON(data, 8) || json.Unmarshal(data, &v) != nil || !matches(approvalID, v.ID) || v.ID != rec.ID || v.State != "consumed" {
			return unreachable(), false
		}
		a.drop(ctx, q, rec)
		return ApprovalAnswer{State: ApprovalAllowed, RequestID: rec.DisplayID}, false
	}
	switch problem(data).Code {
	case "approval.lapsed", "approval.consumed", "approval.not_approved":
		a.drop(ctx, q, rec)
		return ApprovalAnswer{State: ApprovalLapsed, RequestID: rec.DisplayID}, false
	case "approval.fingerprint_mismatch":
		return mismatch, true
	}
	return refused(status, data), false
}

// changedBindings names the bindings that differ, as changed_bindings of the event schema does.
func changedBindings(before, after schema.Bindings) []string {
	unbound := func(b schema.Bindings) bool { return b.FileUnbound != nil && *b.FileUnbound }
	var names []string
	for _, b := range []struct {
		name string
		same bool
	}{
		{"env.sha256", before.EnvSHA256 == after.EnvSHA256},
		{"file", slices.Equal(before.FileSHA256, after.FileSHA256) && unbound(before) == unbound(after)},
		{"git.head", before.GitHead == after.GitHead},
		{"git.remote_url", before.GitRemoteURL == after.GitRemoteURL},
		{"mcp.launch_id", before.MCPLaunchID == after.MCPLaunchID},
		{"mcp.tool_hash", before.MCPToolHash == after.MCPToolHash},
	} {
		if !b.same {
			names = append(names, b.name)
		}
	}
	return names
}

// create is step 3.3: POST /v1/device/approvals with the stored Idempotency-Key, F2, the bindings
// and the card material of the record (names and hashes, never a value), total 5 s. answered
// reports whether Control replied at all (a revocation is a reply).
func (a Approvals) create(ctx context.Context, q ApprovalQuery, rec *approvalRecord) (v approvalView, ans ApprovalAnswer, answered, ok bool) {
	b := rec.Bindings
	body := ApprovalUpload{
		ActionFingerprint: rec.F2, FingerprintVersion: 2, RuleID: q.RuleID, RouteGroup: q.Group, PolicyHash: q.PolicyHash,
		BundleVersion: int64(q.BundleVersion), TwoPerson: q.TwoPerson, AllowSelfApproval: q.AllowSelfApproval, Reason: q.Reason, TimeoutS: int64(q.TimeoutS), HoldS: int64(q.HoldS), GrantValidS: int64(q.GrantValidS), LocalEventID: q.EventID,
		Bindings: Bindings{
			GitHead: b.GitHead, GitRemoteURL: b.GitRemoteURL, FileUnbound: b.FileUnbound != nil && *b.FileUnbound,
			EnvSHA256: b.EnvSHA256, MCPLaunchID: b.MCPLaunchID, MCPToolHash: b.MCPToolHash,
		},
	}
	body.BindingsDisplay.Commit, body.BindingsDisplay.Remote = b.GitHead[:min(7, len(b.GitHead))], b.GitRemoteURL
	body.BindingsDisplay.Files, body.BindingsDisplay.EnvNames = []string{}, append([]string{}, rec.EnvNames...)
	for _, f := range b.FileSHA256 {
		body.Bindings.FileSHA256 = append(body.Bindings.FileSHA256, FileBinding{Path: f.Path, SHA256: f.SHA256})
		body.BindingsDisplay.Files = append(body.BindingsDisplay.Files, f.Path)
	}
	body.Session.Mode, body.Session.Client, body.Session.SessionID, body.Session.ClientVersion = q.SessionMode, q.Client, q.SessionID, q.ClientVersion
	body.Session.ClientPermissionMode = q.PermissionMode
	body.Action.Kind, body.Action.NativeTool = q.Kind, q.NativeTool
	body.Context.Level = "minimal" // no card material leaves the device until the rule's context is wired
	status, data, err := a.call(ctx, q, 5*time.Second, "POST", "/v1/device/approvals", body, rec.IdempotencyKey)
	v, ans, ok = a.view(status, data, err, "")
	return v, ans, err == nil || errors.Is(err, ErrRevoked), ok
}

// wait is GET …/wait?timeout_s=t, bounded by t + 5 s and by the end of the approver path.
func (a Approvals) wait(ctx context.Context, q ApprovalQuery, rec *approvalRecord, t int) (approvalView, ApprovalAnswer, bool) {
	if !matches(approvalID, rec.ID) {
		return approvalView{}, unreachable(), false
	}
	path := fmt.Sprintf("/v1/device/approvals/%s/wait?timeout_s=%d", rec.ID, t)
	status, data, err := a.call(ctx, q, time.Duration(t+5)*time.Second, "GET", path, nil, "")
	if status == 404 && err == nil {
		return approvalView{State: "gone"}, ApprovalAnswer{}, true // the request is unknown: ask again
	}
	return a.view(status, data, err, rec.ID)
}

// view parses a 200 or 201 answer with a request; anything else is the refusing answer.
func (a Approvals) view(status int, data []byte, err error, id string) (approvalView, ApprovalAnswer, bool) {
	if err != nil {
		return approvalView{}, failed(err), false
	}
	if status != 200 && status != 201 {
		return approvalView{}, refused(status, data), false
	}
	var v approvalView
	if !boundedJSON(data, 8) || json.Unmarshal(data, &v) != nil || !matches(approvalID, v.ID) || (id != "" && v.ID != id) ||
		!matches(approvalDisplay, v.DisplayID) || (v.Comment != nil && len(*v.Comment) > 4096) {
		return approvalView{}, unreachable(), false
	}
	switch v.State {
	case "pending", "approved", "denied", "expired", "cancelled", "consumed", "lapsed":
		return v, ApprovalAnswer{}, true
	}
	return approvalView{}, unreachable(), false
}

// holdGrace is how long after hold_s every call of the approver path has ended: the watchdog
// fires at hold_s + 5 s (SEC-22), so the hook's own answer has 3 s to be written before it. A
// long poll asks for at most ceil(remaining) s, so Control's own answer still fits.
const holdGrace = 2 * time.Second

func holdOf(q ApprovalQuery) time.Duration {
	if q.HoldS <= 0 {
		return 90 * time.Second
	}
	return time.Duration(q.HoldS) * time.Second
}

// call is one exchange bounded by limit and by hold_s + holdGrace after the hook started, so a
// call that Control accepts and never answers cannot run into the watchdog.
func (a Approvals) call(ctx context.Context, q ApprovalQuery, limit time.Duration, method, path string, body Request, idempotency string) (int, []byte, error) {
	limit = min(limit, q.Started.Add(holdOf(q)+holdGrace).Sub(a.Now()))
	if limit <= 0 {
		return 0, nil, context.DeadlineExceeded
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return a.Client.call(ctx, method, path, body, idempotency)
}

func (a Approvals) pause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	if a.Sleep != nil {
		a.Sleep(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// failed maps a transport error: revocation is its own answer, everything else is unreachable.
func failed(err error) ApprovalAnswer {
	if errors.Is(err, ErrRevoked) {
		return ApprovalAnswer{State: ApprovalRevoked}
	}
	return unreachable()
}

type problemBody struct {
	NextAvailable string `json:"next_available_at"`
	Code          string `json:"code"`
	Until         string `json:"until"`
}

func problem(data []byte) problemBody {
	var p problemBody
	_ = json.Unmarshal(data, &p)
	return p
}

// refused maps the documented refusals of §4.4 step 3.7. Any other 4xx is Control refusing the
// request: refused, which never reaches the rule's on_unreachable. 408, 429, 5xx and anything
// else are no successful response (step 3.6): unreachable.
func refused(status int, data []byte) ApprovalAnswer {
	p := problem(data)
	switch {
	case status == 403 && p.Code == "device.outdated":
		return ApprovalAnswer{State: ApprovalOutdated}
	case status == 409 && p.Code == "approval.emergency_blocked":
		end := p.Until
		if end == "" {
			end = p.NextAvailable // the creation refusal names the end of the switch as next_available_at
		}
		until, err := time.Parse(time.RFC3339Nano, end)
		if err != nil {
			until = time.Time{} // unknown end: the message names no time
		}
		return ApprovalAnswer{State: ApprovalEmergency, Until: until}
	case status == 409 && p.Code == "approval.outside_hours":
		until, err := time.Parse(time.RFC3339Nano, p.NextAvailable)
		if err != nil {
			until = time.Time{}
		}
		return ApprovalAnswer{State: ApprovalOutsideHours, Until: until}
	case status == 408 || status == 429:
		return unreachable()
	case status >= 400 && status < 500:
		return ApprovalAnswer{State: ApprovalRefused}
	}
	return unreachable()
}

func (a Approvals) name(key string) string { return "state/approvals/" + key + ".json" }

// load returns the stored request of q; an unreadable record, or one bound to another
// fingerprint or rule, is no record and is removed.
func (a Approvals) load(ctx context.Context, q ApprovalQuery) *approvalRecord {
	state, err := readState(ctx, a.Home, a.name(q.Key), true)
	if err != nil || len(state) == 0 {
		if err != nil {
			a.remove(q.Key)
		}
		return nil
	}
	raw, _ := json.Marshal(state)
	var rec approvalRecord
	if json.Unmarshal(raw, &rec) != nil || rec.Fingerprint != q.Fingerprint || rec.RuleID != q.RuleID || !matches(approvalUUID, rec.IdempotencyKey) ||
		!matches(approvalHash, rec.F2) || !matches(approvalHash, rec.Digest) {
		a.remove(q.Key)
		return nil
	}
	return &rec
}

func (a Approvals) save(ctx context.Context, key string, rec *approvalRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writeFile(ctx, a.Home, a.name(key), data)
}

func (a Approvals) remove(key string) {
	root, err := os.OpenRoot(a.Home)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	_ = root.Remove(a.name(key))
}
