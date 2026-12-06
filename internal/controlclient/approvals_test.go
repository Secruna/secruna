// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/hook"

	"github.com/google/go-cmp/cmp"
)

// apRequest is one approval request held by the fake Control.
type apRequest struct {
	id, display, state, fingerprint, rule, comment string
	expires, decideAt, grantUntil                  time.Time
	decision                                       string // the state the request takes at decideAt
}

// apFault is an injected answer for one endpoint: an error (no response) or a status and code.
type apFault struct {
	err    bool
	hang   bool // accepted, never answered
	status int
	code   string
	until  string
}

// approvalControl is Control's approvals API on a fake clock (guard-runtime §14.6), as an
// http.RoundTripper: no socket, no real time. A long poll advances the clock by its timeout or
// to the scheduled decision; every call adds latency.
type approvalControl struct {
	t        *testing.T
	home     string
	mu       sync.Mutex
	now      time.Time
	latency  time.Duration
	down     bool                // blackholed: every call fails after its own timeout
	faults   map[string]*apFault // by endpoint: create, wait, consume
	plan     []apPlan            // decisions for requests in creation order
	reqs     map[string]*apRequest
	order    []string
	byIdem   map[string]string
	waits    []int           // the timeout_s of every wait call
	hung     []time.Duration // the limit of every call that hung
	creates  int
	consumes int
}

// apPlan decides the n-th created request after the delay.
type apPlan struct {
	after    time.Duration
	decision string
	comment  string
}

func apStart() time.Time { return time.Date(2026, 11, 22, 14, 31, 0, 0, time.UTC) }

func newApprovalControl(t *testing.T) (*approvalControl, Approvals) {
	t.Helper()
	cfg := config(t)
	f := &approvalControl{t: t, home: cfg.Home, now: apStart(), faults: map[string]*apFault{}, reqs: map[string]*apRequest{}, byIdem: map[string]string{}}
	cfg.Now, cfg.Transport = f.Now, f
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ids := 0
	return f, Approvals{
		Client: c, Home: cfg.Home, Now: f.Now,
		Sleep:   func(_ context.Context, d time.Duration) { f.advance(d) },
		NewUUID: func() string { ids++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", ids) },
	}
}

func (f *approvalControl) Now() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }

func (f *approvalControl) advance(d time.Duration) { f.mu.Lock(); f.now = f.now.Add(d); f.mu.Unlock() }

func (f *approvalControl) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(f.latency)
	if f.down {
		f.now = f.now.Add(5 * time.Second)
		return nil, errors.New("blackholed")
	}
	path := r.URL.Path
	var body map[string]any
	if r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
	}
	switch {
	case r.Method == "POST" && path == "/v1/device/approvals":
		return f.create(r, body)
	case r.Method == "GET" && strings.HasSuffix(path, "/wait"):
		return f.wait(r)
	case r.Method == "POST" && strings.HasSuffix(path, "/consume"):
		return f.consume(r, body)
	}
	return apReply(404, map[string]any{"code": "resource.not_found"}), nil
}

func (f *approvalControl) fault(r *http.Request, kind string) (*http.Response, bool, error) {
	ft := f.faults[kind]
	if ft == nil {
		return nil, false, nil
	}
	if ft.hang { // the connection is accepted and never answered: the call ends at its own limit
		dl, ok := r.Context().Deadline()
		if !ok {
			f.t.Errorf("%s call without a deadline", kind)
			return nil, true, errors.New("hung")
		}
		limit := time.Until(dl).Round(100 * time.Millisecond) // the limit given, not the time of day
		f.hung = append(f.hung, limit)
		f.now = f.now.Add(limit)
		return nil, true, context.DeadlineExceeded
	}
	if ft.err {
		return nil, true, errors.New("injected")
	}
	return apReply(ft.status, map[string]any{"code": ft.code, "until": ft.until}), true, nil
}

func (f *approvalControl) create(r *http.Request, body map[string]any) (*http.Response, error) {
	idem := r.Header.Get("Idempotency-Key")
	// The Idempotency-Key is in the local record before the first attempt (§14.6).
	if !f.recordHolds(idem) {
		f.t.Errorf("create with Idempotency-Key %q before the local record holds it", idem)
	}
	if resp, ok, err := f.fault(r, "create"); ok {
		return resp, err
	}
	if id, ok := f.byIdem[idem]; ok && idem != "" {
		return apReply(200, f.view(f.reqs[id])), nil
	}
	f.creates++
	n := len(f.order) + 1
	timeout, _ := body["timeout_s"].(float64)
	q := &apRequest{
		id: fmt.Sprintf("apr_%026d", n), display: "r_9QX4K" + strconv.Itoa(n), state: "pending",
		fingerprint: fmt.Sprint(body["action_fingerprint"]), rule: fmt.Sprint(body["rule_id"]),
		expires: f.now.Add(time.Duration(timeout) * time.Second),
	}
	if n <= len(f.plan) {
		q.decideAt, q.decision, q.comment = f.now.Add(f.plan[n-1].after), f.plan[n-1].decision, f.plan[n-1].comment
	}
	f.reqs[q.id], f.byIdem[idem] = q, q.id
	f.order = append(f.order, q.id)
	if f.faults["create-lost"] != nil { // created, but the answer never arrives
		return nil, errors.New("injected")
	}
	return apReply(201, f.view(q)), nil
}

// recordHolds reports whether a file of state/approvals holds the key.
func (f *approvalControl) recordHolds(idem string) bool {
	files, _ := filepath.Glob(filepath.Join(f.home, "state", "approvals", "*.json"))
	for _, file := range files {
		if raw, err := os.ReadFile(file); err == nil && idem != "" && bytes.Contains(raw, []byte(idem)) {
			return true
		}
	}
	return false
}

func (f *approvalControl) settle(q *apRequest) {
	if q.state == "pending" && q.decision != "" && !f.now.Before(q.decideAt) {
		q.state = q.decision
		if q.state == "approved" {
			q.grantUntil = q.decideAt.Add(15 * time.Minute)
		}
	}
	if q.state == "pending" && !f.now.Before(q.expires) {
		q.state = "expired"
	}
}

func (f *approvalControl) wait(r *http.Request) (*http.Response, error) {
	timeout, err := strconv.Atoi(r.URL.Query().Get("timeout_s"))
	if err != nil || timeout < 0 || timeout > 25 {
		f.t.Errorf("wait with timeout_s %q", r.URL.Query().Get("timeout_s"))
	}
	f.waits = append(f.waits, timeout)
	if resp, ok, err := f.fault(r, "wait"); ok {
		if f.faults["wait"].hang {
			return resp, err
		}
		f.now = f.now.Add(time.Duration(timeout) * time.Second)
		return resp, err
	}
	q := f.reqs[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/device/approvals/"), "/wait")]
	if q == nil {
		return apReply(404, map[string]any{"code": "resource.not_found"}), nil
	}
	f.settle(q)
	if q.state == "pending" {
		end := f.now.Add(time.Duration(timeout) * time.Second)
		if q.decision != "" && q.decideAt.Before(end) {
			end = q.decideAt
		}
		f.now = end
		f.settle(q)
	}
	return apReply(200, f.view(q)), nil
}

func (f *approvalControl) consume(r *http.Request, body map[string]any) (*http.Response, error) {
	f.consumes++
	if resp, ok, err := f.fault(r, "consume"); ok {
		return resp, err
	}
	q := f.reqs[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/device/approvals/"), "/consume")]
	switch {
	case q == nil:
		return apReply(404, map[string]any{"code": "resource.not_found"}), nil
	case q.state == "consumed":
		return apReply(409, map[string]any{"code": "approval.consumed"}), nil
	case q.state != "approved":
		return apReply(409, map[string]any{"code": "approval.not_approved"}), nil
	case f.now.After(q.grantUntil):
		q.state = "lapsed"
		return apReply(409, map[string]any{"code": "approval.lapsed"}), nil
	case body["action_fingerprint"] != q.fingerprint || body["rule_id"] != q.rule:
		return apReply(409, map[string]any{"code": "approval.fingerprint_mismatch"}), nil
	}
	q.state = "consumed"
	return apReply(200, map[string]any{"id": q.id, "state": "consumed"}), nil
}

func (f *approvalControl) view(q *apRequest) map[string]any {
	v := map[string]any{"id": q.id, "display_id": q.display, "state": q.state, "expires_at": q.expires.Format(time.RFC3339Nano), "server_time": f.now.Format(time.RFC3339Nano)}
	if q.comment != "" && q.state == "denied" {
		v["comment"] = q.comment
	}
	return v
}

func apReply(status int, v any) *http.Response {
	raw, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}
}

// query is the Ask of one action: the fingerprint is derived from the working directory, as the
// version-1 fingerprint is (conventions §4.2).
func apQuery(cwd, rule string, started time.Time) ApprovalQuery {
	fp := sha256.Sum256([]byte("claude-code\nshell\n" + cwd))
	f := "sha256:" + hex.EncodeToString(fp[:])
	k := sha256.Sum256([]byte(f + "\n" + rule))
	return ApprovalQuery{
		Key: hex.EncodeToString(k[:])[:32], Fingerprint: f, RuleID: rule, Group: "payments-leads", Reason: "Push to a protected branch.",
		PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", Client: "claude-code", EventID: "evt_01jd4a9c2e5h8k1n4q7t0w3z6b",
		TimeoutS: 1800, HoldS: 90, Started: started,
	}
}

const apRule = "user/push-to-main-needs-lead"

func apRecords(t *testing.T, home string) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, "state", "approvals", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

// The hook declares its approver port (hook.ApprovalQuery, hook.ApprovalAnswer, the answer states)
// without importing this package; the conversions compile, and the states match, only while the
// two declarations agree.
func TestApprovalPortMatchesTheHook(t *testing.T) {
	q := hook.ApprovalQuery{Key: "k", Fingerprint: "f", RuleID: "r", HoldS: 90}
	if got := ApprovalQuery(q); got.Key != "k" || got.Fingerprint != "f" || got.RuleID != "r" || got.HoldS != 90 {
		t.Errorf("query conversion: %+v", got)
	}
	a := ApprovalAnswer{State: ApprovalDenied, RequestID: "r_9QX4KM", Comment: "c"}
	if got := hook.ApprovalAnswer(a); got.State != hook.ApprovalDenied || got.RequestID != "r_9QX4KM" || got.Comment != "c" {
		t.Errorf("answer conversion: %+v", got)
	}
	states := [][2]string{
		{ApprovalAllowed, hook.ApprovalAllowed},
		{ApprovalDenied, hook.ApprovalDenied},
		{ApprovalExpired, hook.ApprovalExpired},
		{ApprovalLapsed, hook.ApprovalLapsed},
		{ApprovalWaiting, hook.ApprovalWaiting},
		{ApprovalUnreachable, hook.ApprovalUnreachable},
		{ApprovalRevoked, hook.ApprovalRevoked},
		{ApprovalOutdated, hook.ApprovalOutdated},
		{ApprovalEmergency, hook.ApprovalEmergency},
	}
	for _, s := range states {
		if s[0] != s[1] {
			t.Errorf("state %q here is %q in the hook", s[0], s[1])
		}
	}
}

// TestApprovalBranches covers every branch of guard-runtime §4.4 step 3 against the fake Control
// with injected latency and faults: the outcome, the message material, and what is left on disk.
func TestApprovalBranches(t *testing.T) {
	expires := apStart().Add(30 * time.Minute)
	cases := []struct {
		name    string
		plan    []apPlan
		latency time.Duration
		down    bool
		faults  map[string]*apFault
		want    ApprovalAnswer
		records int // state/approvals files left
	}{
		{name: "hold then release", plan: []apPlan{{after: 40 * time.Second, decision: "approved"}}, latency: 300 * time.Millisecond, want: ApprovalAnswer{State: ApprovalAllowed, RequestID: "r_9QX4K1"}},
		{name: "deny with comment", plan: []apPlan{{after: 10 * time.Second, decision: "denied", comment: "Not before the release review."}}, want: ApprovalAnswer{State: ApprovalDenied, RequestID: "r_9QX4K1", Comment: "Not before the release review."}},
		{name: "expire", plan: []apPlan{{after: 20 * time.Second, decision: "expired"}}, want: ApprovalAnswer{State: ApprovalExpired, RequestID: "r_9QX4K1"}},
		{name: "lapse on consume", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 409, code: "approval.lapsed"}}, want: ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4K1"}},
		{name: "consumed by a concurrent call", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 409, code: "approval.consumed"}}, want: ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4K1"}},
		{name: "hold elapsed", latency: 2 * time.Second, want: ApprovalAnswer{State: ApprovalWaiting, RequestID: "r_9QX4K1", ExpiresAt: expires.Add(2 * time.Second)}, records: 1},
		{name: "unreachable", down: true, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		{name: "unreachable for the whole hold", faults: map[string]*apFault{"wait": {err: true}}, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		{name: "server error on create", faults: map[string]*apFault{"create": {status: 503, code: "server.unavailable"}}, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		{name: "revoked", faults: map[string]*apFault{"create": {status: 403, code: "device.revoked"}}, want: ApprovalAnswer{State: ApprovalRevoked}, records: 1},
		{name: "outdated", faults: map[string]*apFault{"create": {status: 403, code: "device.outdated"}}, want: ApprovalAnswer{State: ApprovalOutdated}, records: 1},
		{name: "emergency", faults: map[string]*apFault{"create": {status: 409, code: "approval.emergency_blocked", until: "2026-11-22T18:00:00Z"}}, want: ApprovalAnswer{State: ApprovalEmergency, Until: time.Date(2026, 11, 22, 18, 0, 0, 0, time.UTC)}, records: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, a := newApprovalControl(t)
			f.plan, f.latency, f.down = tc.plan, tc.latency, tc.down
			if tc.faults != nil {
				f.faults = tc.faults
			}
			got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart()))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("answer (-want +got):\n%s", diff)
			}
			if n := apRecords(t, a.Home); n != tc.records {
				t.Errorf("records left: %d, want %d", n, tc.records)
			}
			// The hook's answer is due within hold_s + 5 s of its start (SEC-22).
			if elapsed := f.Now().Sub(apStart()); elapsed > 95*time.Second {
				t.Errorf("answered after %v, beyond hold_s + 5 s", elapsed)
			}
			for _, w := range f.waits {
				if w > 25 {
					t.Errorf("wait timeout_s %d above 25", w)
				}
			}
		})
	}
}

// TestApprovalRetryWithinValidity: a request still pending when the hold elapsed is kept; a retry of
// the identical action after approval passes exactly once, and a retry with a changed working
// directory creates a new request (FR-4.6, conventions §4.2).
func TestApprovalRetryWithinValidity(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 3 * time.Minute, decision: "approved"}}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalWaiting {
		t.Fatalf("first call: %+v, want waiting", got)
	}
	f.advance(10 * time.Minute) // approved at 3 minutes; the retry comes within 15 minutes of it
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalAllowed {
		t.Fatalf("retry after approval: %+v, want allowed", got)
	}
	if f.waits[len(f.waits)-1] != 0 {
		t.Errorf("an existing record is checked with timeout_s=0, got %d", f.waits[len(f.waits)-1])
	}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State == ApprovalAllowed {
		t.Fatalf("second retry passed again: %+v", got)
	}
	if f.creates != 2 {
		t.Errorf("creates after the consumed grant: %d, want 2 (the second retry asks again)", f.creates)
	}
	if got := a.Resolve(t.Context(), apQuery("/work/other", apRule, f.Now())); got.State == ApprovalAllowed {
		t.Fatalf("changed working directory passed: %+v", got)
	}
	if f.creates != 3 {
		t.Errorf("creates after the changed working directory: %d, want 3", f.creates)
	}
}

// TestApprovalIdempotentCreate: a create whose answer was lost is retried with the same
// Idempotency-Key, so Control returns the same request instead of a second one (§14.6).
func TestApprovalIdempotentCreate(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: time.Minute, decision: "approved"}}
	f.faults["create-lost"] = &apFault{err: true}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalUnreachable {
		t.Fatalf("first call: %+v, want unreachable", got)
	}
	delete(f.faults, "create-lost")
	f.advance(2 * time.Minute)
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalAllowed {
		t.Fatalf("retry: %+v, want allowed", got)
	}
	if f.creates != 1 {
		t.Errorf("creates: %d, want 1", f.creates)
	}
}

// TestApprovalFingerprintBinding is the property of conventions §4.2: a grant is valid for one
// fingerprint and one deciding rule id. Whatever action or rule is tried after an approval, only
// the approved pair is released, and only once.
func TestApprovalFingerprintBinding(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11)) //nolint:gosec // G404: a fixed seed makes the property test reproducible; nothing here is a secret.
	for i := range 40 {
		f, a := newApprovalControl(t)
		f.plan = []apPlan{{decision: "approved"}}
		approved := apQuery("/work/app", apRule, f.Now())
		if got := a.Resolve(t.Context(), approved); got.State != ApprovalAllowed {
			t.Fatalf("case %d: approved pair: %+v", i, got)
		}
		// A request approved for the pair, still unconsumed, then tried by other pairs.
		f.plan = append(f.plan, apPlan{decision: "approved"})
		other := approved
		switch rng.IntN(3) {
		case 0:
			other = apQuery(fmt.Sprintf("/work/app-%d", rng.IntN(1000)), apRule, f.Now())
		case 1:
			other = apQuery("/work/app", fmt.Sprintf("user/rule-%d", rng.IntN(1000)), f.Now())
		default:
			other = apQuery(fmt.Sprintf("/work/x-%d", rng.IntN(1000)), fmt.Sprintf("user/r-%d", rng.IntN(1000)), f.Now())
		}
		// The other pair's record points at the approved request: Control refuses the mismatch.
		if err := os.MkdirAll(filepath.Join(a.Home, "state", "approvals"), 0o700); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		q := &apRequest{id: fmt.Sprintf("apr_%026d", 900+i), display: "r_OTHER", state: "approved", fingerprint: approved.Fingerprint, rule: approved.RuleID, expires: f.now.Add(time.Hour), grantUntil: f.now.Add(15 * time.Minute)}
		f.reqs[q.id] = q
		f.mu.Unlock()
		rec := fmt.Sprintf(`{"idempotency_key":"00000000-0000-4000-8000-999999999999","id":%q,"display_id":"r_OTHER","fingerprint":%q,"rule_id":%q,"expires_at":"2026-11-22T16:00:00Z"}`, q.id, other.Fingerprint, other.RuleID)
		if err := os.WriteFile(filepath.Join(a.Home, "state", "approvals", other.Key+".json"), []byte(rec), 0o600); err != nil {
			t.Fatal(err)
		}
		f.plan[len(f.plan)-1] = apPlan{} // the new request of the other pair stays pending
		if got := a.Resolve(t.Context(), other); got.State == ApprovalAllowed {
			t.Fatalf("case %d: a grant for %s/%s released %s/%s", i, approved.Fingerprint, approved.RuleID, other.Fingerprint, other.RuleID)
		}
		if q.state == "consumed" {
			t.Fatalf("case %d: the approved request was consumed by another pair", i)
		}
	}
}

// TestApprovalHangingCallEndsBeforeTheWatchdog: Control accepts a call and never answers. Every call
// of the approver path still ends at least 3 s before the watchdog (hold_s + 5 s after the hook
// started), so the hook's own refusing answer is written first (SEC-22, guard-runtime §9.2).
func TestApprovalHangingCallEndsBeforeTheWatchdog(t *testing.T) {
	cases := []struct {
		name  string
		hold  int
		plan  []apPlan
		fault string
	}{
		{name: "wait, short hold", hold: 20, fault: "wait"},
		{name: "wait, default hold", hold: 90, fault: "wait"},
		{name: "consume at the end of the hold", hold: 20, plan: []apPlan{{after: 19 * time.Second, decision: "approved"}}, fault: "consume"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, a := newApprovalControl(t)
			f.plan, f.faults = tc.plan, map[string]*apFault{tc.fault: {hang: true}}
			q := apQuery("/work/app", apRule, apStart())
			q.HoldS = tc.hold
			if got := a.Resolve(t.Context(), q); got.State != ApprovalUnreachable {
				t.Errorf("answer %+v, want unreachable", got)
			}
			if len(f.hung) == 0 {
				t.Fatal("no call hung")
			}
			watchdog := time.Duration(tc.hold+5) * time.Second
			if elapsed := f.Now().Sub(apStart()); elapsed > watchdog-3*time.Second {
				t.Errorf("answered %v after the start (calls limited to %v), want at least 3 s before the watchdog at %v", elapsed, f.hung, watchdog)
			}
		})
	}
}

// TestApprovalHookSeam drives the hook's resolver through this client against the fake Control:
// the request Control receives carries the action's own fingerprint and deciding rule, a second
// action under the same rule gets its own request, and only the approved action passes, once.
func TestApprovalHookSeam(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 3 * time.Minute, decision: "approved"}}
	r := hook.Resolver{Approvals: func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
		return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
	}}
	request := func(cwd string) hook.Request {
		q := apQuery(cwd, apRule, f.Now())
		return hook.Request{
			Decision: "ask", Mode: "enforce", Route: "approvers:payments-leads", RuleID: apRule, Reason: q.Reason,
			ActionFingerprint: q.Fingerprint, SessionMode: "interactive", Client: "claude-code", Event: "PreToolUse",
			EventID: q.EventID, Enrolled: true, TimeoutS: 1800, OnUnreachable: "deny", Started: f.Now(),
		}
	}
	first := request("/work/app")
	if got := r.Resolve(t.Context(), first); got.Outcome != hook.DenyWaiting {
		t.Fatalf("first call: %+v, want deny_waiting", got)
	}
	created := f.reqs[f.order[0]]
	if created.fingerprint != first.ActionFingerprint || created.rule != first.RuleID {
		t.Fatalf("Control received %q/%q, want %q/%q", created.fingerprint, created.rule, first.ActionFingerprint, first.RuleID)
	}
	f.advance(5 * time.Minute) // approved at 3 minutes
	other := request("/work/other")
	if got := r.Resolve(t.Context(), other); got.Outcome == hook.AllowByGrant {
		t.Fatalf("another action under the same rule passed: %+v", got)
	}
	if f.creates != 2 || created.state == "consumed" || f.reqs[f.order[1]].fingerprint != other.ActionFingerprint {
		t.Fatalf("creates %d, first request %q, second fingerprint %q", f.creates, created.state, f.reqs[f.order[1]].fingerprint)
	}
	if got := r.Resolve(t.Context(), request("/work/app")); got.Outcome != hook.AllowByGrant {
		t.Fatalf("retry of the approved action: %+v, want allow_by_grant", got)
	}
	if got := r.Resolve(t.Context(), request("/work/app")); got.Outcome == hook.AllowByGrant {
		t.Fatalf("second retry passed again: %+v", got)
	}
}

// FuzzApprovalAnswer: no create, wait or error body from Control yields a panic, an allowing
// answer, or a state outside the documented set; an unusable body is unreachable.
func FuzzApprovalAnswer(f *testing.F) {
	f.Add(200, []byte(`{"id":"apr_00000000000000000000000001","display_id":"r_9QX4KM","state":"approved"}`))
	f.Add(409, []byte(`{"code":"approval.emergency_blocked","until":"2026-11-22T18:00:00Z"}`))
	f.Add(200, []byte(`[[[[[[[[[[[[`))
	f.Fuzz(func(t *testing.T, status int, data []byte) {
		v, ans, ok := Approvals{}.view(status, data, nil, "")
		if ok {
			switch v.State {
			case "pending", "approved", "denied", "expired", "cancelled", "consumed", "lapsed":
			default:
				t.Fatalf("state %q accepted", v.State)
			}
			return
		}
		switch ans.State {
		case ApprovalUnreachable, ApprovalOutdated, ApprovalEmergency:
		default:
			t.Fatalf("refusal %q from status %d", ans.State, status)
		}
	})
}
