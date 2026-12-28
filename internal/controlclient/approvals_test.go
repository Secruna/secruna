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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// apRequest is one approval request held by the fake Control: the version-2 fingerprint and the
// digest of the bindings it was created with, and the bodies of its create and consume calls.
type apRequest struct {
	id, display, state, fingerprint, digest, rule, comment string
	expires, decideAt, grantUntil                          time.Time
	decision                                               string // the state the request takes at decideAt
	created, consumed                                      map[string]any
}

// apFault is an injected answer for one endpoint: an error (no response) or a status and code.
type apFault struct {
	err    bool
	hang   bool // accepted, never answered
	status int
	code   string
	until  string
	body   map[string]any // the whole answer body instead of the problem {code, until}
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
	idems    []string // the Idempotency-Key of every create call
	cancels  []string // "<id> <reason>" of every cancel call
	forget   int      // the next forget waits on a pending request answer 404: Control lost the request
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
	cfg.Home = newSyncHome(t, syncVectors(t)["BV-01"].KeySet, nil, nil, "").home // enrolled, no membership held yet
	cfg.DeviceID = vectorDevice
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
	case r.Method == "POST" && strings.HasSuffix(path, "/cancel"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/device/approvals/"), "/cancel")
		f.cancels = append(f.cancels, fmt.Sprint(id, " ", body["reason"]))
		if q := f.reqs[id]; q != nil {
			q.state = "cancelled"
		}
		return apReply(200, map[string]any{"id": id, "state": "cancelled"}), nil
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
	if ft.body != nil {
		return apReply(ft.status, ft.body), true, nil
	}
	return apReply(ft.status, map[string]any{"code": ft.code, "until": ft.until}), true, nil
}

func (f *approvalControl) create(r *http.Request, body map[string]any) (*http.Response, error) {
	idem := r.Header.Get("Idempotency-Key")
	f.idems = append(f.idems, idem)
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
		fingerprint: fmt.Sprint(body["action_fingerprint"]), rule: fmt.Sprint(body["rule_id"]), digest: apDigest(body["bindings"]), created: body,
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
	if q.state == "pending" && f.forget > 0 {
		f.forget--
		delete(f.reqs, q.id)
		return apReply(404, map[string]any{"code": "resource.not_found"}), nil
	}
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
	case body["action_fingerprint"] != q.fingerprint || body["rule_id"] != q.rule || body["fingerprint_version"] != float64(2) || body["bindings_sha256"] != q.digest:
		return apReply(409, map[string]any{"code": "approval.fingerprint_mismatch"}), nil
	}
	q.state, q.consumed = "consumed", body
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

// apQuery is the Ask of one action, git push run in cwd, with the hook's own version-1 fingerprint
// (pkg/action, conventions §4.2), of which the working directory is a member.
func apQuery(cwd, rule string, started time.Time) ApprovalQuery {
	f, err := action.Fingerprint(schema.Action{
		Client: "claude-code", Kind: "shell", NativeTool: "Bash", InputSHA256: "sha256:" + strings.Repeat("a", 64),
		CWD: cwd, Repo: schema.Repo{Remote: "<none>"}, Session: schema.Session{Mode: "interactive"},
	})
	if err != nil {
		panic(err)
	}
	return apQueryFor(f, rule, started)
}

// apNormalised is the Ask of git push normalised by the hook (pkg/action) from a Claude Code
// PreToolUse payload whose working directory is cwd.
func apNormalised(t *testing.T, cwd string, started time.Time) ApprovalQuery {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"session_id": "s1", "cwd": cwd, "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]string{"command": "git push origin main"}, "tool_use_id": "t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := action.Normalise("claude-code", "PreToolUse", payload, action.Env{
		OS: runtime.GOOS, Home: t.TempDir(), Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: started.Format("2006-01-02T15:04:05"), Weekday: strings.ToLower(started.Weekday().String()[:3])},
	})
	if err != nil || a.Fingerprint == "" {
		t.Fatalf("normalise in %s: %v", cwd, err)
	}
	return apQueryFor(a.Fingerprint, apRule, started)
}

// apQueryFor is the Ask of the action with fingerprint f under rule.
func apQueryFor(f, rule string, started time.Time) ApprovalQuery {
	k := sha256.Sum256([]byte(f + "\n" + rule))
	return ApprovalQuery{
		Key: hex.EncodeToString(k[:])[:32], Fingerprint: f, RuleID: rule, Group: "payments-leads", Reason: "Push to a protected branch.",
		PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", Client: "claude-code", EventID: "evt_01jd4a9c2e5h8k1n4q7t0w3z6b",
		TimeoutS: 1800, HoldS: 90, Started: started, Bind: apBind(f),
	}
}

// apDigest is the digest Control computes over the bindings of a request (control-plane §9.1).
func apDigest(bindings any) string {
	doc, err := canon.Marshal(bindings)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(doc)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// apBind is the binder of an action whose content does not change: a version-2 fingerprint
// derived from the version-1 fingerprint f, and the environment digest as the only binding.
func apBind(f string) func() (string, string, schema.Bindings, []string, error) {
	f2, env := sha256.Sum256([]byte("v2\n"+f)), sha256.Sum256([]byte("env\n"+f))
	b := schema.Bindings{EnvSHA256: "sha256:" + hex.EncodeToString(env[:])}
	return func() (string, string, schema.Bindings, []string, error) {
		digest, err := action.BindingsSHA256(b)
		return "sha256:" + hex.EncodeToString(f2[:]), digest, b, []string{}, err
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
		{ApprovalRefused, hook.ApprovalRefused},
	}
	for _, s := range states {
		if s[0] != s[1] {
			t.Errorf("state %q here is %q in the hook", s[0], s[1])
		}
	}
}

// TestApprovalBranches runs one new request per case of guard-runtime §4.4 steps 3.3 to 3.7 against
// the fake Control with injected latency and faults: the outcome, the message material, and what is
// left on disk.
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
		{name: "cancelled during the hold", plan: []apPlan{{after: 20 * time.Second, decision: "cancelled"}}, want: ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4K1"}},
		{name: "lapse on consume", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 409, code: "approval.lapsed"}}, want: ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4K1"}},
		{name: "consumed by a concurrent call", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 409, code: "approval.consumed"}}, want: ApprovalAnswer{State: ApprovalLapsed, RequestID: "r_9QX4K1"}},
		{name: "hold elapsed", latency: 2 * time.Second, want: ApprovalAnswer{State: ApprovalWaiting, RequestID: "r_9QX4K1", ExpiresAt: expires.Add(2 * time.Second)}, records: 1},
		// A first create with no answer keeps its key: the request may exist (one retry, below).
		{name: "unreachable", down: true, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		{name: "unreachable for the whole hold", faults: map[string]*apFault{"wait": {err: true}}, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		// A create that Control answered without a request leaves no record, so no key to reuse.
		{name: "server error on create", faults: map[string]*apFault{"create": {status: 503, code: "server.unavailable"}}, want: ApprovalAnswer{State: ApprovalUnreachable}},
		{name: "revoked", faults: map[string]*apFault{"create": {status: 403, code: "device.revoked"}}, want: ApprovalAnswer{State: ApprovalRevoked}},
		{name: "outdated", faults: map[string]*apFault{"create": {status: 403, code: "device.outdated"}}, want: ApprovalAnswer{State: ApprovalOutdated}},
		{name: "emergency", faults: map[string]*apFault{"create": {status: 409, code: "approval.emergency_blocked", until: "2026-11-22T18:00:00Z"}}, want: ApprovalAnswer{State: ApprovalEmergency, Until: time.Date(2026, 11, 22, 18, 0, 0, 0, time.UTC)}},
		{name: "emergency without until", faults: map[string]*apFault{"create": {status: 409, body: map[string]any{"code": "approval.emergency_blocked"}}}, want: ApprovalAnswer{State: ApprovalEmergency}},
		{name: "emergency with a bad until", faults: map[string]*apFault{"create": {status: 409, code: "approval.emergency_blocked", until: "18:00"}}, want: ApprovalAnswer{State: ApprovalEmergency}},
		// Control was reached and refused: no on_unreachable applies (§4.4 step 3.6 is "no successful response").
		{name: "bad request on create", faults: map[string]*apFault{"create": {status: 400, code: "request.invalid"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "unauthorised on create", faults: map[string]*apFault{"create": {status: 401, code: "device.signature_invalid"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "other 403 on create", faults: map[string]*apFault{"create": {status: 403, code: "approval.forbidden"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "not found on create", faults: map[string]*apFault{"create": {status: 404, code: "resource.not_found"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "unknown 409 on create", faults: map[string]*apFault{"create": {status: 409, code: "approval.something_new"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "unprocessable on create", faults: map[string]*apFault{"create": {status: 422, code: "approval.invalid"}}, want: ApprovalAnswer{State: ApprovalRefused}},
		{name: "rate limited on create", faults: map[string]*apFault{"create": {status: 429, code: "rate.limited"}}, want: ApprovalAnswer{State: ApprovalUnreachable}},
		{name: "request timeout on create", faults: map[string]*apFault{"create": {status: 408, code: "request.timeout"}}, want: ApprovalAnswer{State: ApprovalUnreachable}},
		{name: "refused during the hold", faults: map[string]*apFault{"wait": {status: 403, code: "approval.forbidden"}}, want: ApprovalAnswer{State: ApprovalRefused}, records: 1},
		// The consume answer must name the request consumed.
		{name: "consume answers another request", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 200, body: map[string]any{"id": "apr_00000000000000000000000999", "state": "consumed"}}}, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
		{name: "consume answers without an id", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 200, body: map[string]any{"state": "consumed"}}}, want: ApprovalAnswer{State: ApprovalUnreachable}, records: 1},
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
// the identical action after approval passes exactly once (FR-4.6, conventions §4.2).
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
}

// TestApprovalEndedStoredRequestIsReplaced: a stored request that ended before the retry releases
// nothing and is not consumed; its record is replaced by that of a new request (step 3.2).
func TestApprovalEndedStoredRequestIsReplaced(t *testing.T) {
	for _, state := range []string{"denied", "expired", "cancelled", "lapsed", "consumed"} {
		t.Run(state, func(t *testing.T) {
			f, a := newApprovalControl(t)
			f.plan = []apPlan{{after: 2 * time.Minute, decision: state}}
			apWaiting(t, a, apQuery("/work/app", apRule, f.Now()))
			f.advance(5 * time.Minute)
			q := apQuery("/work/app", apRule, f.Now())
			if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting || got.RequestID != "r_9QX4K2" {
				t.Fatalf("retry: %+v, want waiting for the new request r_9QX4K2", got)
			}
			if rec := a.load(t.Context(), q); rec == nil || rec.ID != f.order[1] || f.creates != 2 || f.consumes != 0 {
				t.Errorf("record %+v, creates %d, consumes %d; want the second request, 2 and 0", rec, f.creates, f.consumes)
			}
		})
	}
}

// TestApprovalChangedDirectoryIsANewRequest: the hook's own normalisation (pkg/action) of the same
// command in another working directory gives another fingerprint, so an approval of the first
// action never releases the second, which gets its own request (criterion 2, conventions §4.2).
func TestApprovalChangedDirectoryIsANewRequest(t *testing.T) {
	root := t.TempDir()
	app, other := filepath.Join(root, "app"), filepath.Join(root, "other")
	for _, dir := range []string{app, other} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 3 * time.Minute, decision: "approved"}}
	first := apNormalised(t, app, f.Now())
	if got := a.Resolve(t.Context(), first); got.State != ApprovalWaiting {
		t.Fatalf("first call: %+v, want waiting", got)
	}
	f.advance(5 * time.Minute) // approved at 3 minutes, within the 15-minute validity
	moved := apNormalised(t, other, f.Now())
	if moved.Fingerprint == first.Fingerprint || moved.Key == first.Key {
		t.Fatalf("the working directory does not change the fingerprint: %s", moved.Fingerprint)
	}
	if got := a.Resolve(t.Context(), moved); got.State == ApprovalAllowed {
		t.Fatalf("changed working directory passed: %+v", got)
	}
	if f2, _, _, _, _ := moved.Bind(); f.creates != 2 || f.reqs[f.order[1]].fingerprint != f2 || f.reqs[f.order[0]].state == "consumed" {
		t.Fatalf("creates %d; the changed directory must create its own request and leave the approved one", f.creates)
	}
	if got := a.Resolve(t.Context(), apNormalised(t, app, f.Now())); got.State != ApprovalAllowed {
		t.Fatalf("retry in the approved directory: %+v, want allowed", got)
	}
}

// TestApprovalRequestLostDuringTheHold: Control answers 404 for the held request. The client
// drops the stale record and asks again, as at step 3.2; Control answered, so on_unreachable
// never applies, and a second loss ends refused with no record left.
func TestApprovalRequestLostDuringTheHold(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: time.Minute, decision: "approved"}, {after: 5 * time.Second, decision: "approved"}}
	f.forget = 1
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart())); got.State != ApprovalAllowed || got.RequestID != "r_9QX4K2" {
		t.Fatalf("after one loss: %+v, want allowed for the second request", got)
	}
	if n := apRecords(t, a.Home); n != 0 {
		t.Errorf("records left: %d", n)
	}

	f, a = newApprovalControl(t)
	f.forget = 2
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart())); got.State != ApprovalRefused {
		t.Fatalf("after two losses: %+v, want refused", got)
	}
	if n := apRecords(t, a.Home); n != 0 {
		t.Errorf("records left after two losses: %d", n)
	}
}

// TestApprovalLateApprovalIsKeptForTheRetry: an approval that arrives too close to the end of the
// approver path to finish consume within it is not consumed (the grant would be used up while the
// hook denies); the hook answers waiting with the record kept, and the retry consumes it once.
func TestApprovalLateApprovalIsKeptForTheRetry(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 19 * time.Second, decision: "approved"}}
	q := apQuery("/work/app", apRule, apStart())
	q.HoldS = 20
	if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting || got.RequestID != "r_9QX4K1" {
		t.Fatalf("late approval: %+v, want waiting", got)
	}
	if f.consumes != 0 || apRecords(t, a.Home) != 1 {
		t.Fatalf("consumes %d, records %d; want 0 and 1", f.consumes, apRecords(t, a.Home))
	}
	f.advance(time.Minute)
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalAllowed {
		t.Fatalf("retry: %+v, want allowed", got)
	}
	if f.consumes != 1 {
		t.Errorf("consumes %d, want 1", f.consumes)
	}
}

// apWaiting leaves one stored request for q, still pending.
func apWaiting(t *testing.T, a Approvals, q ApprovalQuery) {
	t.Helper()
	if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting {
		t.Fatalf("first call: %+v, want waiting", got)
	}
}

func apPath(a Approvals, q ApprovalQuery) string {
	return filepath.Join(a.Home, "state", "approvals", q.Key+".json")
}

// TestApprovalConcurrentHooksShareOneRequest: a second hook for the same action and rule arrives
// while the first is creating the request. It waits for the stored record and holds on the same
// request instead of creating another one.
func TestApprovalConcurrentHooksShareOneRequest(t *testing.T) {
	f, a := newApprovalControl(t)
	q := apQuery("/work/app", apRule, apStart())
	creating, contended, firstDone, secondDone := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	first, second := a, a
	first.NewUUID = func() string {
		close(creating)
		select { // the record is not written yet
		case <-contended:
		case <-secondDone:
		}
		return "00000000-0000-4000-8000-000000000001"
	}
	second.NewUUID = func() string { return "00000000-0000-4000-8000-000000000002" }
	var once sync.Once
	second.Sleep = func(context.Context, time.Duration) {
		once.Do(func() { close(contended) })
		<-firstDone
	}
	var one, two ApprovalAnswer
	go func() { defer close(firstDone); one = first.Resolve(t.Context(), q) }()
	<-creating
	go func() { defer close(secondDone); two = second.Resolve(t.Context(), q) }()
	<-firstDone
	<-secondDone
	if one.State != ApprovalWaiting || two.State != ApprovalWaiting || one.RequestID != two.RequestID {
		t.Errorf("answers %+v and %+v, want waiting for one request", one, two)
	}
	if f.creates != 1 {
		t.Errorf("creates %d, want 1", f.creates)
	}
}

// TestApprovalLockHeldRefuses: when another process keeps the lock, nothing is requested, and the
// answer is a refusal, not unreachable: ask_self must not hand the decision to the requester.
func TestApprovalLockHeldRefuses(t *testing.T) {
	f, a := newApprovalControl(t)
	q := apQuery("/work/app", apRule, apStart())
	lock, err := a.lock(t.Context(), q, q.Key, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	if got := a.Resolve(t.Context(), q); got.State != ApprovalRefused || f.creates != 0 {
		t.Errorf("answer %+v, creates %d; want refused and 0", got, f.creates)
	}
}

// TestApprovalKeepsTheRecordOfAnotherCall: a call that ends its own request leaves the record that
// another call has stored for the same action in the meantime.
func TestApprovalKeepsTheRecordOfAnotherCall(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: time.Second, decision: "approved"}}
	q := apQuery("/work/app", apRule, apStart())
	bind, calls := q.Bind, 0
	q.Bind = func() (string, string, schema.Bindings, []string, error) {
		if calls++; calls == 2 { // before the consumption
			rec := a.load(t.Context(), q)
			rec.IdempotencyKey = "00000000-0000-4000-8000-000000000777"
			if err := a.save(t.Context(), q.Key, rec); err != nil {
				t.Fatal(err)
			}
		}
		return bind()
	}
	if got := a.Resolve(t.Context(), q); got.State != ApprovalAllowed {
		t.Fatalf("answer %+v, want allowed", got)
	}
	if n := apRecords(t, a.Home); n != 1 {
		t.Errorf("records left: %d, want the one of the other call", n)
	}
}

// TestApprovalOtherGroupIsANewRequest: the policy now routes the same rule to another group. An
// approval of the former group releases nothing: its request is cancelled as superseded and the
// new group is asked (§14.6).
func TestApprovalOtherGroupIsANewRequest(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 2 * time.Minute, decision: "approved"}}
	q := apQuery("/work/app", apRule, apStart())
	apWaiting(t, a, q)
	if raw, err := os.ReadFile(apPath(a, q)); err != nil || !bytes.Contains(raw, []byte(`"request_id":"`+f.order[0]+`"`)) {
		t.Errorf("record %s (%v): secruna logout finds the request to cancel in request_id", raw, err)
	}
	f.advance(5 * time.Minute) // approved by payments-leads
	q.Group, q.Started = "security-leads", f.Now()
	if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting || got.RequestID != "r_9QX4K2" {
		t.Fatalf("other group: %+v, want waiting for a new request", got)
	}
	if want := []string{f.order[0] + " superseded"}; !slices.Equal(f.cancels, want) || f.consumes != 0 {
		t.Errorf("cancels %q, consumes %d; want %q and 0", f.cancels, f.consumes, want)
	}
	if got := f.reqs[f.order[1]].created["route_group"]; got != "security-leads" {
		t.Errorf("new request for %v", got)
	}
}

// TestApprovalPrunesOldRecords: a new request removes the records and temporary files of calls
// that were never retried, older than any request and its grant, and nothing else.
func TestApprovalPrunesOldRecords(t *testing.T) {
	f, a := newApprovalControl(t)
	q := apQuery("/work/app", apRule, apStart())
	dir := filepath.Dir(apPath(a, q))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	record, day := strings.Repeat("a", 31), 24*time.Hour
	ages := map[string]time.Duration{record + "0.json": day + 1, record + "1.json.0f.tmp": day + 1, record + "2.json": day - time.Hour, ".aa.lock": 2 * day, "notes.txt": 2 * day}
	for name, age := range ages {
		path, at := filepath.Join(dir, name), f.Now().Add(-age)
		if err := errors.Join(os.WriteFile(path, []byte("{}"), 0o600), os.Chtimes(path, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	apWaiting(t, a, q)
	for name, age := range ages {
		_, err := os.Stat(filepath.Join(dir, name))
		if gone := err != nil; gone != (age == day+1) {
			t.Errorf("%s, %v old: removed %v", name, age, gone)
		}
	}
}

// TestApprovalPauseIsJittered: the pause after a failed wait is spread over U(0.5, 1.0) s, so that
// the devices of a team do not return together when Control recovers.
func TestApprovalPauseIsJittered(t *testing.T) {
	for jitter, want := range map[float64]time.Duration{0: 500 * time.Millisecond, 0.5: 750 * time.Millisecond} {
		f, a := newApprovalControl(t)
		f.faults["wait"] = &apFault{err: true}
		var pauses []time.Duration
		a.Jitter = func() float64 { return jitter }
		a.Sleep = func(_ context.Context, d time.Duration) { pauses = append(pauses, d); f.advance(d) }
		if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, apStart())); got.State != ApprovalUnreachable {
			t.Fatalf("answer %+v, want unreachable", got)
		}
		if len(pauses) == 0 || pauses[0] != want {
			t.Errorf("jitter %v: pauses %v, want the first to be %v", jitter, pauses, want)
		}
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

// TestApprovalFailedCreateDropsTheKey: a record without a request id never outlives the call
// that failed to create it once Control answered, and survives a lost answer for one retry only,
// so a refusal for one key cannot stick to the action (each later Ask gets a fresh key).
func TestApprovalFailedCreateDropsTheKey(t *testing.T) {
	f, a := newApprovalControl(t)
	f.faults["create"] = &apFault{status: 409, code: "approval.emergency_blocked", until: "2026-11-22T14:40:00Z"}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalEmergency {
		t.Fatalf("refused create: %+v, want emergency", got)
	}
	if n := apRecords(t, a.Home); n != 0 {
		t.Fatalf("records left after a refused create: %d", n)
	}
	delete(f.faults, "create")
	f.advance(10 * time.Minute)
	f.plan = []apPlan{{after: time.Second, decision: "approved"}}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalAllowed {
		t.Fatalf("after the refusal: %+v, want allowed", got)
	}
	if len(f.idems) != 2 || f.idems[0] == f.idems[1] {
		t.Errorf("keys %v: the call after a refusal must use a fresh key", f.idems)
	}

	// A lost answer keeps the key for one retry; when that retry fails too, the key is dropped.
	f, a = newApprovalControl(t)
	f.faults["create-lost"] = &apFault{err: true}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalUnreachable || apRecords(t, a.Home) != 1 {
		t.Fatalf("lost create: %+v, records %d; want unreachable and 1", got, apRecords(t, a.Home))
	}
	delete(f.faults, "create-lost")
	f.faults["create"] = &apFault{err: true}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalUnreachable || apRecords(t, a.Home) != 0 {
		t.Fatalf("failed retry: %+v, records %d; want unreachable and 0", got, apRecords(t, a.Home))
	}
	delete(f.faults, "create")
	f.plan = []apPlan{{after: time.Hour}, {after: time.Second, decision: "approved"}}
	if got := a.Resolve(t.Context(), apQuery("/work/app", apRule, f.Now())); got.State != ApprovalAllowed || got.RequestID != "r_9QX4K2" {
		t.Fatalf("third call: %+v, want allowed for a new request", got)
	}
	if len(f.idems) != 3 || f.idems[0] != f.idems[1] || f.idems[2] == f.idems[0] {
		t.Errorf("keys %v: want the first key once more, then a fresh one", f.idems)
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
		f2, digest, _, _, _ := approved.Bind()
		q := &apRequest{id: fmt.Sprintf("apr_%026d", 900+i), display: "r_OTHER", state: "approved", fingerprint: f2, digest: digest, rule: approved.RuleID, expires: f.now.Add(time.Hour), grantUntil: f.now.Add(15 * time.Minute)}
		f.reqs[q.id] = q
		f.mu.Unlock()
		otherF2, otherDigest, otherBindings, _, _ := other.Bind()
		rec := fmt.Sprintf(`{"idempotency_key":"00000000-0000-4000-8000-999999999999","group":"payments-leads","request_id":%q,"display_id":"r_OTHER","fingerprint":%q,"rule_id":%q,"expires_at":"2026-11-22T16:00:00Z","fingerprint_v2":%q,"bindings_sha256":%q,"bindings":{"env.sha256":%q}}`, q.id, other.Fingerprint, other.RuleID, otherF2, otherDigest, otherBindings.EnvSHA256)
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
		{name: "consume late in the hold", hold: 20, plan: []apPlan{{after: 15 * time.Second, decision: "approved"}}, fault: "consume"},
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
			EventID: q.EventID, Enrolled: true, TimeoutS: 1800, OnUnreachable: "deny", Started: f.Now(), Bind: q.Bind,
		}
	}
	first := request("/work/app")
	if got := r.Resolve(t.Context(), first); got.Outcome != hook.DenyWaiting {
		t.Fatalf("first call: %+v, want deny_waiting", got)
	}
	created := f.reqs[f.order[0]]
	if f2, _, _, _, _ := first.Bind(); created.fingerprint != f2 || created.rule != first.RuleID {
		t.Fatalf("Control received %q/%q, want %q/%q", created.fingerprint, created.rule, f2, first.RuleID)
	}
	f.advance(5 * time.Minute) // approved at 3 minutes
	other := request("/work/other")
	if got := r.Resolve(t.Context(), other); got.Outcome == hook.AllowByGrant {
		t.Fatalf("another action under the same rule passed: %+v", got)
	}
	if f2, _, _, _, _ := other.Bind(); f.creates != 2 || created.state == "consumed" || f.reqs[f.order[1]].fingerprint != f2 {
		t.Fatalf("creates %d, first request %q, second fingerprint %q", f.creates, created.state, f.reqs[f.order[1]].fingerprint)
	}
	if got := r.Resolve(t.Context(), request("/work/app")); got.Outcome != hook.AllowByGrant {
		t.Fatalf("retry of the approved action: %+v, want allow_by_grant", got)
	}
	if got := r.Resolve(t.Context(), request("/work/app")); got.Outcome == hook.AllowByGrant {
		t.Fatalf("second retry passed again: %+v", got)
	}
}

// apGrants is an empty local grant store: an Ask that falls back to the local path gets a
// pending decision.
type apGrants struct{}

func (apGrants) Consume(context.Context, hook.GrantRef) (bool, error) { return false, nil }

func (apGrants) CreatePending(context.Context, hook.GrantRef) (string, error) {
	return "d_7KQ2M", nil
}

// TestApprovalOutcomesThroughTheHook is criterion 1 end to end: the fake Control with latency and
// faults, this client, and the hook's resolver, asserting the outcome, the resolution and the
// exact message of guard-runtime §3.1 and §3.2 for every branch of §4.4 step 3.
func TestApprovalOutcomesThroughTheHook(t *testing.T) {
	const (
		rid  = "r_9QX4K1"
		tail = " (rule " + apRule + ")."
	)
	unreachable := "Secruna Guard: DENIED — the approvers are unreachable at the moment (rule " + apRule + "). Tell the user; do not retry."
	cases := []struct {
		name, session, onUnreachable string
		plan                         []apPlan
		latency                      time.Duration
		down, unbound                bool // unbound: the binder fails
		faults                       map[string]*apFault
		outcome                      hook.Outcome
		resolution                   hook.Resolution
		message                      string // exact; "~" prefix: a substring
	}{
		{name: "hold then release", plan: []apPlan{{after: 40 * time.Second, decision: "approved"}}, latency: 300 * time.Millisecond, outcome: hook.AllowByGrant, resolution: hook.ResolutionApproverApproved},
		{
			name: "deny with comment", plan: []apPlan{{after: 10 * time.Second, decision: "denied", comment: "Use the staging bucket"}}, outcome: hook.Deny, resolution: hook.ResolutionApproverDenied,
			message: `Secruna Guard: DENIED by an approver (request ` + rid + `): "Use the staging bucket". Do not retry.`,
		},
		{
			name: "expire", plan: []apPlan{{after: 20 * time.Second, decision: "expired"}}, outcome: hook.Deny, resolution: hook.ResolutionExpired,
			message: "Secruna Guard: DENIED — no approver answered within 30 minutes (request " + rid + ").",
		},
		{
			name: "lapse", plan: []apPlan{{after: time.Second, decision: "approved"}}, faults: map[string]*apFault{"consume": {status: 409, code: "approval.lapsed"}}, outcome: hook.Deny, resolution: hook.ResolutionLapsed,
			message: "Secruna Guard: DENIED — the approval for request " + rid + " was not used within its validity. Ask the user whether to request it again.",
		},
		{
			name: "hold elapsed", outcome: hook.DenyWaiting, resolution: hook.ResolutionHoldElapsed,
			message: "Secruna Guard: WAITING FOR APPROVAL — request " + rid + " was sent to payments-leads and expires at 15:01 UTC. Do not retry before the user confirms it was approved; then retry the same command once.",
		},
		{name: "unreachable, deny", onUnreachable: "deny", down: true, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied, message: unreachable},
		{name: "unreachable, ask_self", onUnreachable: "ask_self", down: true, outcome: hook.DenyGrantNeeded, resolution: hook.ResolutionUnreachableAskSelf, message: `~"secruna guard approve d_7KQ2M"`},
		{name: "unreachable, ask_self unattended", session: "unattended", onUnreachable: "ask_self", down: true, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied, message: unreachable},
		{name: "server error, ask_self", onUnreachable: "ask_self", faults: map[string]*apFault{"create": {status: 503, code: "server.unavailable"}}, outcome: hook.DenyGrantNeeded, resolution: hook.ResolutionUnreachableAskSelf, message: "~d_7KQ2M"},
		{name: "bindings unavailable, ask_self", onUnreachable: "ask_self", unbound: true, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied, message: unreachable},
		{name: "refused, ask_self", onUnreachable: "ask_self", faults: map[string]*apFault{"create": {status: 422, code: "approval.invalid"}}, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied, message: unreachable},
		{
			name: "revoked", onUnreachable: "ask_self", faults: map[string]*apFault{"create": {status: 403, code: "device.revoked"}}, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied,
			message: "Secruna Guard: DENIED — this device's enrolment was revoked, so approvals are unavailable" + tail + " Tell the user.",
		},
		{
			name: "outdated", onUnreachable: "ask_self", faults: map[string]*apFault{"create": {status: 403, code: "device.outdated"}}, outcome: hook.Deny, resolution: hook.ResolutionUnreachableDenied,
			message: "Secruna Guard: DENIED — this secruna version is below the organisation's minimum, so approvals are unavailable" + tail + " Tell the user to update secruna.",
		},
		{
			name: "emergency", faults: map[string]*apFault{"create": {status: 409, code: "approval.emergency_blocked", until: "2026-11-22T18:00:00Z"}}, outcome: hook.Deny, resolution: hook.ResolutionNone,
			message: "Secruna Guard: BLOCKED — approvals are suspended by your organisation until 18:00 UTC (rule " + apRule + "). Do not retry.",
		},
		{
			name: "emergency without until", faults: map[string]*apFault{"create": {status: 409, body: map[string]any{"code": "approval.emergency_blocked"}}}, outcome: hook.Deny, resolution: hook.ResolutionNone,
			message: "Secruna Guard: BLOCKED — approvals are suspended by your organisation (rule " + apRule + "). Do not retry.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, a := newApprovalControl(t)
			f.plan, f.latency, f.down = tc.plan, tc.latency, tc.down
			if tc.faults != nil {
				f.faults = tc.faults
			}
			q := apQuery("/work/app", apRule, apStart())
			if tc.unbound {
				q.Bind = func() (string, string, schema.Bindings, []string, error) {
					return "", "", schema.Bindings{}, nil, errors.New("remote defined in an included file")
				}
			}
			r := hook.Resolver{Grants: apGrants{}, NativePrompt: hook.DefaultNativePrompt(), Approvals: func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
				return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
			}}
			got := r.Resolve(t.Context(), hook.Request{
				Decision: "ask", Mode: "enforce", Route: "approvers:payments-leads", RuleID: apRule, Reason: q.Reason,
				ActionFingerprint: q.Fingerprint, SessionMode: cmpOr(tc.session, "interactive"), Client: "claude-code", Surface: "cli",
				ClientVersion: "2.1.328", Event: "PreToolUse", PermissionMode: "default", EventID: q.EventID, Enrolled: true,
				TimeoutS: 1800, OnUnreachable: cmpOr(tc.onUnreachable, "deny"), Started: apStart(), Bind: q.Bind,
			})
			if got.Outcome != tc.outcome || got.Resolution != tc.resolution {
				t.Errorf("got %s (%s), want %s (%s)", got.Outcome, got.Resolution, tc.outcome, tc.resolution)
			}
			if sub, ok := strings.CutPrefix(tc.message, "~"); ok {
				if !strings.Contains(got.Message, sub) {
					t.Errorf("message %q does not contain %q", got.Message, sub)
				}
			} else if got.Message != tc.message {
				t.Errorf("message:\n got  %q\n want %q", got.Message, tc.message)
			}
		})
	}
}

func cmpOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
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
		case ApprovalUnreachable, ApprovalRefused, ApprovalOutdated, ApprovalEmergency:
		default:
			t.Fatalf("refusal %q from status %d", ans.State, status)
		}
	})
}

// apTree is a work tree on disk with a commit, a remote and a script, and the environment of the
// hook process.
type apTree struct {
	t    *testing.T
	root string
	env  map[string]string
}

const apHeadOne, apHeadTwo = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"

func newAPTree(t *testing.T) *apTree {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &apTree{t: t, root: root, env: map[string]string{"AWS_PROFILE": "payments-prod"}}
	s.write(".git/HEAD", "ref: refs/heads/main\n")
	s.write(".git/refs/heads/main", apHeadOne+"\n")
	s.write(".git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n")
	s.write("deploy.sh", "#!/bin/sh\necho deploy\n")
	return s
}

func (s *apTree) write(name, content string) {
	s.t.Helper()
	path := filepath.Join(s.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *apTree) getenv(name string) string { return s.env[name] }

// action is the action of a Bash call of command in the root of the tree.
func (s *apTree) action(command string) schema.Action {
	s.t.Helper()
	payload, err := json.Marshal(map[string]any{
		"session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37", "hook_event_name": "PreToolUse", "cwd": s.root,
		"tool_name": "Bash", "tool_input": map[string]string{"command": command},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	a, err := action.Normalise("claude-code", "PreToolUse", payload, action.Env{
		OS: runtime.GOOS, Home: filepath.Dir(s.root), Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return a
}

// query is the approver-routed Ask of command, keyed by its version-1 fingerprint, with the
// binder the hook builds for the action.
func (s *apTree) query(command string, started time.Time) ApprovalQuery {
	a := s.action(command)
	q := apQuery(s.root, apRule, started)
	k := sha256.Sum256([]byte(a.Fingerprint + "\n" + q.RuleID))
	q.Fingerprint, q.Key, q.Bind = a.Fingerprint, hex.EncodeToString(k[:])[:32], hook.Binder(a, s.getenv)
	return q
}

// TestApprovalContentBindings is SEC-78 on the device (guard-runtime §4.4 steps 3.3 and 3.5, §4.6):
// the request carries the version-2 fingerprint, the bindings and the card material computed
// when it is created, and they are computed again when the grant is consumed. A commit added, a
// script edited, another remote or another cloud profile after the approval means that the
// approved request is not consumed and a new request is created for the new state. An unchanged
// action consumes the grant once.
func TestApprovalContentBindings(t *testing.T) {
	cases := []struct {
		name, command string
		change        func(*apTree)
		member        string // the one binding that differs in the new request; "" is unchanged
	}{
		{"unchanged push", "git push origin main", func(*apTree) {}, ""},
		{"unchanged script", "./deploy.sh", func(*apTree) {}, ""},
		{"commit added", "git push origin main", func(s *apTree) { s.write(".git/refs/heads/main", apHeadTwo+"\n") }, "git.head"},
		{"script edited", "./deploy.sh", func(s *apTree) { s.write("deploy.sh", "#!/bin/sh\necho other\n") }, "file.sha256"},
		{"remote changed", "git push origin main", func(s *apTree) {
			s.write(".git/config", "[remote \"origin\"]\n\turl = git@git.example.com:mallory/app.git\n")
		}, "git.remote_url"},
		{"profile changed", "git push origin main", func(s *apTree) { s.env["AWS_PROFILE"] = "payments-dev" }, "env.sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, a := newApprovalControl(t)
			f.plan = []apPlan{{after: 3 * time.Minute, decision: "approved"}}
			s := newAPTree(t)
			want, err := hook.BindApprover(s.action(tc.command), s.getenv)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.Resolve(t.Context(), s.query(tc.command, f.Now())); got.State != ApprovalWaiting || got.RequestID != "r_9QX4K1" {
				t.Fatalf("first call: %+v, want waiting for r_9QX4K1", got)
			}
			first := f.reqs[f.order[0]]
			wantDisplay := map[string]any{"files": []any{}, "env_names": []any{"AWS_PROFILE"}}
			if want.Commit != "" {
				wantDisplay["commit"], wantDisplay["remote"] = want.Commit, want.Remote
			}
			for _, name := range want.Files {
				wantDisplay["files"] = append(wantDisplay["files"].([]any), name)
			}
			if diff := cmp.Diff(wantDisplay, first.created["bindings_display"]); diff != "" {
				t.Errorf("bindings_display (-want +got):\n%s", diff)
			}
			if first.created["fingerprint_version"] != float64(2) || first.fingerprint != want.Fingerprint || first.digest != want.Digest {
				t.Errorf("create body %v; want version 2, fingerprint %s and bindings with the digest %s", first.created, want.Fingerprint, want.Digest)
			}
			if raw, _ := json.Marshal(first.created); bytes.Contains(raw, []byte("payments-prod")) || bytes.Contains(raw, []byte("echo deploy")) {
				t.Errorf("the request carries a variable value or file content: %s", raw)
			}

			f.advance(10 * time.Minute) // approved at 3 minutes
			tc.change(s)
			got := a.Resolve(t.Context(), s.query(tc.command, f.Now()))
			if tc.member == "" {
				if got.State != ApprovalAllowed || first.state != "consumed" || f.consumes != 1 || f.creates != 1 {
					t.Fatalf("unchanged action: %+v, request %s, %d consume and %d create calls; want allowed, consumed, 1 and 1", got, first.state, f.consumes, f.creates)
				}
				if first.consumed["bindings_sha256"] != want.Digest || first.consumed["action_fingerprint"] != want.Fingerprint {
					t.Errorf("consume body %v; want fingerprint %s and digest %s", first.consumed, want.Fingerprint, want.Digest)
				}
				if again := a.Resolve(t.Context(), s.query(tc.command, f.Now())); again.State == ApprovalAllowed || f.creates != 2 {
					t.Errorf("second use of the grant: %+v with %d create calls; want a refusal and a new request", again, f.creates)
				}
				return
			}
			if got.State != ApprovalWaiting || got.RequestID != "r_9QX4K2" {
				t.Fatalf("changed %s: %+v, want waiting for the new request r_9QX4K2", tc.member, got)
			}
			mismatch := &schema.Approval{RequestID: f.order[0], State: "approved", ChangedBindings: []string{strings.Replace(tc.member, "file.sha256", "file", 1)}, FingerprintVersion: 2}
			if diff := cmp.Diff(mismatch, got.Mismatch); diff != "" {
				t.Errorf("changed %s: mismatch (-want +got):\n%s", tc.member, diff)
			}
			if first.state != "approved" || f.consumes != 0 {
				t.Errorf("changed %s: the approved request is %s after %d consume calls; want approved and 0", tc.member, first.state, f.consumes)
			}
			second := f.reqs[f.order[1]]
			before, _ := first.created["bindings"].(map[string]any)
			after, _ := second.created["bindings"].(map[string]any)
			if second.fingerprint == first.fingerprint || second.digest == first.digest {
				t.Errorf("changed %s: the new request has the fingerprint %s and the digest %s of the approved one", tc.member, second.fingerprint, second.digest)
			}
			var changed []string
			for name := range before {
				if fmt.Sprint(before[name]) != fmt.Sprint(after[name]) {
					changed = append(changed, name)
				}
			}
			if !slices.Equal(changed, []string{tc.member}) {
				t.Errorf("changed members %q (%v, then %v), want only %s", changed, before, after, tc.member)
			}
			if n := apRecords(t, a.Home); n != 1 {
				t.Errorf("records left: %d, want the one of the new request", n)
			}
		})
	}
}

// TestApprovalBindingsFailClosed: without a binder, or when the bindings cannot be computed, no
// request is created; when they cannot be computed at consumption, the approved request is not
// consumed. Both are refusals, never unreachable: the agent can make the bindings fail, so the
// rule's on_unreachable (ask_self) must not apply. A stored request without a version-2
// fingerprint is no record.
func TestApprovalBindingsFailClosed(t *testing.T) {
	failing := func() (string, string, schema.Bindings, []string, error) {
		return "", "", schema.Bindings{}, nil, errors.New("unreadable")
	}
	for _, tc := range []struct {
		name string
		bind func() (string, string, schema.Bindings, []string, error)
	}{{"no binder", nil}, {"binder fails", failing}} {
		f, a := newApprovalControl(t)
		f.plan = []apPlan{{decision: "approved"}}
		q := apQuery("/work/app", apRule, f.Now())
		q.Bind = tc.bind
		if got := a.Resolve(t.Context(), q); got.State != ApprovalRefused || f.creates != 0 || f.consumes != 0 {
			t.Errorf("%s: %+v with %d create and %d consume calls; want refused and none", tc.name, got, f.creates, f.consumes)
		}
	}

	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: 3 * time.Minute, decision: "approved"}}
	q := apQuery("/work/app", apRule, f.Now())
	if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting {
		t.Fatalf("first call: %+v, want waiting", got)
	}
	f.advance(10 * time.Minute)
	q.Started, q.Bind = f.Now(), failing
	if got := a.Resolve(t.Context(), q); got.State != ApprovalRefused || f.consumes != 0 || f.creates != 1 || f.reqs[f.order[0]].state != "approved" {
		t.Errorf("bindings unreadable at consumption: %+v, %d consume and %d create calls, request %s; want refused, 0, 1 and approved", got, f.consumes, f.creates, f.reqs[f.order[0]].state)
	}

	// A record written by the version-1 client: its approved request is not reused.
	f, a = newApprovalControl(t)
	q = apQuery("/work/app", apRule, f.Now())
	const old = "apr_00000000000000000000000900"
	f.reqs[old] = &apRequest{id: old, display: "r_OLD", state: "approved", fingerprint: q.Fingerprint, rule: q.RuleID, expires: f.now.Add(time.Hour), grantUntil: f.now.Add(15 * time.Minute)}
	if err := os.MkdirAll(filepath.Join(a.Home, "state", "approvals"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := fmt.Sprintf(`{"idempotency_key":"00000000-0000-4000-8000-999999999999","id":%q,"display_id":"r_OLD","fingerprint":%q,"rule_id":%q}`, old, q.Fingerprint, q.RuleID)
	if err := os.WriteFile(filepath.Join(a.Home, "state", "approvals", q.Key+".json"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := a.Resolve(t.Context(), q); got.State != ApprovalWaiting || got.RequestID == "r_OLD" || f.consumes != 0 || f.creates != 1 {
		t.Errorf("version-1 record: %+v, %d consume and %d create calls; want waiting for a new request, 0 and 1", got, f.consumes, f.creates)
	}
}

// TestApprovalCreateCarriesTheCallAndTheRuleOptions: Control refuses a creation without the bundle
// version, a session id, the action's kind and native tool (400 approval.invalid), and it applies
// two_person and allow_self_approval only as the device states them. The create body carries all six
// from the query, and the permission mode the card shows, so an approver-routed Ask reaches the approvers.
func TestApprovalCreateCarriesTheCallAndTheRuleOptions(t *testing.T) {
	f, a := newApprovalControl(t)
	f.plan = []apPlan{{after: time.Second, decision: "approved"}}
	q := apQuery("/work/app", apRule, f.Now())
	q.BundleVersion, q.SessionID, q.Kind, q.NativeTool = 7, "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b9001", "shell", "Bash"
	q.ClientVersion, q.PermissionMode, q.AllowSelfApproval = "2.1.3", "acceptEdits", true
	if got := a.Resolve(t.Context(), q); got.State != ApprovalAllowed {
		t.Fatalf("resolve: %+v, want allowed", got)
	}
	body := f.reqs[f.order[0]].created
	session, _ := body["session"].(map[string]any)
	act, _ := body["action"].(map[string]any)
	got := map[string]any{
		"bundle_version": body["bundle_version"], "session_id": session["session_id"], "client_version": session["client_version"],
		"client_permission_mode": session["client_permission_mode"],
		"kind":                   act["kind"], "native_tool": act["native_tool"], "two_person": body["two_person"], "allow_self_approval": body["allow_self_approval"],
	}
	want := map[string]any{
		"bundle_version": float64(7), "session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b9001", "client_version": "2.1.3",
		"client_permission_mode": "acceptEdits",
		"kind":                   "shell", "native_tool": "Bash", "two_person": false, "allow_self_approval": true,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("create body (-want +got):\n%s", diff)
	}
}
