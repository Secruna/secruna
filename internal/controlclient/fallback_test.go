// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

// stateControl serves the membership, a bundle and the device-state endpoint, and keeps every state report.
type stateControl struct {
	mu         sync.Mutex
	membership []byte
	bundle     []byte
	states     [][]byte
}

func (c *stateControl) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reply := func(status int, b []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
	}
	switch r.URL.Path {
	case "/v1/device/membership":
		return reply(200, c.membership)
	case "/v1/device/bundle":
		return reply(200, c.bundle)
	case "/v1/device/state":
		c.states = append(c.states, body)
		return reply(200, []byte(`{"received_at":"2026-11-22T14:31:07.620Z","min_guard_version":"0.1.0","outdated":false,"revoked":false,"server_time":"2026-11-22T14:31:07.620Z"}`))
	}
	return reply(404, []byte(`{"code":"not_found"}`))
}

// faultHook is a build of the secruna binary with the tag testkeys, the only build that reads SECRUNA_TEST_FAULT,
// with a state directory of its own: the baseline policy, installed for claude-code in observe mode.
type faultHook struct {
	bin, home, repo string
	calls           int
}

func newFaultHook(t *testing.T) *faultHook {
	t.Helper()
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../tools/go"
	if runtime.GOOS == "windows" { // tools/go is a POSIX shell script
		bin, goTool = bin+".exe", "go"
	}
	build := exec.CommandContext(t.Context(), goTool, "build", "-ldflags=-X main.version=0.0.0-test", "-tags=testkeys", "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	f := &faultHook{bin: bin, home: privateHome(t), repo: t.TempDir()}
	baseline, err := os.ReadFile("../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(f.home)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(
		os.Mkdir(filepath.Join(f.repo, ".git"), 0o700),
		root.Mkdir("state", 0o700),
		root.WriteFile("policy.yaml", baseline, 0o600),
		root.WriteFile("state/applied.json", []byte(`{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"observe","files":[]}]}`), 0o600),
		root.Close(),
	); err != nil {
		t.Fatal(err)
	}
	return f
}

// evaluate runs the hook once with fault injected into the evaluator ("" for none) and returns the failure kind of
// the decision it logged: what the hook itself recovered, "" for an evaluation that succeeded.
func (f *faultHook) evaluate(t *testing.T, fault string) string {
	t.Helper()
	f.calls++
	id := fmt.Sprintf("toolu_%02d", f.calls)
	payload, err := json.Marshal(map[string]any{
		"session_id": "acme-session", "cwd": f.repo, "permission_mode": "default", "hook_event_name": "PreToolUse",
		"tool_name": "Bash", "tool_input": map[string]any{"command": "git status"}, "tool_use_id": id,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), f.bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", f.home)
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "SECRUNA_") })
	cmd.Env = append(cmd.Env, "SECRUNA_HOME="+f.home, "SECRUNA_UNATTENDED=1", "SECRUNA_TEST_FAULT="+fault)
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hook with fault %q: %v: %s", fault, err, out)
	}
	files, err := filepath.Glob(filepath.Join(f.home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(raw) {
			var rec struct {
				Type    string `json:"type"`
				Failure struct {
					Kind string `json:"kind"`
				} `json:"failure"`
			}
			if err := json.Unmarshal(line, &rec); err != nil {
				t.Fatal(err)
			}
			if rec.Type == "guard.decision" {
				kinds = append(kinds, rec.Failure.Kind)
			}
		}
	}
	if len(kinds) != f.calls {
		t.Fatalf("%d decisions logged after %d calls", len(kinds), f.calls)
	}
	return kinds[len(kinds)-1]
}

// fallbackHome is an enrolled home that held bundle version 11 and accepted version 12 at accepted.
func fallbackHome(t *testing.T) (*syncHome, *stateControl, []byte, time.Time) {
	t.Helper()
	vs := syncVectors(t)
	v := vs["BV-01"]
	held := heldBundle(t, vs)
	membership := []byte(vs["BV-04"].Envelope)
	h := newSyncHome(t, v.KeySet, membership, held, "")
	accepted := at(t, v.Now)
	if err := h.sync("timer", accepted, serveBoth(notModified(), ok200(v.Envelope))); err != nil {
		t.Fatalf("accept version 12: %v", err)
	}
	if !bytes.Equal(h.file(previousBundleFile), held) {
		t.Fatal("accepting a new bundle did not keep the previous verified bundle")
	}
	return h, &stateControl{membership: membership, bundle: v.Envelope}, held, accepted
}

func (h *syncHome) fallback() FallbackConfig {
	cfg := h.config("hook")
	return FallbackConfig{Home: h.home, Now: cfg.Now, Log: cfg.Log, Compile: cfg.Compile}
}

// TestFallbackThreeFailures: three consecutive panics injected into the evaluator of a test build of the hook, under
// a bundle received less than 24 hours ago revert the device to the previous verified bundle, log
// guard.bundle.rejected with runtime_failure, and the next sync reports runtime_failure to Control and does not accept
// the rejected version again. The hook does not call RecordEvaluation yet: the test passes it the kind the hook logged.
func TestFallbackThreeFailures(t *testing.T) {
	h, control, held, accepted := fallbackHome(t)
	hash := h.state().PolicyHash
	h.logs = nil
	h.now = accepted.Add(2 * time.Hour)
	hook := newFaultHook(t)
	if failure := hook.evaluate(t, ""); failure != "" {
		t.Fatalf("an evaluation without a fault failed: %q", failure)
	}
	for i := 1; i <= 3; i++ {
		failure := hook.evaluate(t, FailureEvaluatorPanic)
		if failure != FailureEvaluatorPanic {
			t.Fatalf("the hook logged the injected panic as %q; want %s", failure, FailureEvaluatorPanic)
		}
		reverted, err := RecordEvaluation(t.Context(), h.fallback(), hash, failure)
		if err != nil {
			t.Fatalf("failure %d: %v", i, err)
		}
		if reverted != (i == 3) {
			t.Fatalf("failure %d: reverted = %v", i, reverted)
		}
	}
	if !bytes.Equal(h.file(bundleFile), held) {
		t.Fatal("after three failures the device does not hold the previous bundle")
	}
	got, err := ReadHeld(t.Context(), h.home)
	if err != nil || got.Bundle == nil || got.Bundle.BundleVersion != heldBundleVersion {
		t.Fatalf("ReadHeld = %+v, %v; want version %d", got.Bundle, err, heldBundleVersion)
	}
	if got.PolicyHash == hash || got.PolicyHash == "" {
		t.Fatalf("policy_hash = %q; want the hash recompiled from the previous bundle", got.PolicyHash)
	}
	if len(h.logs) != 1 || h.logs[0].Type != string(event.TypeBundleRejected) || h.logs[0].Rejection != RejectionRuntimeFailure || h.logs[0].Version != 12 {
		t.Fatalf("events = %+v; want one guard.bundle.rejected runtime_failure for version 12", h.logs)
	}
	// The fourth call is decided under the previous bundle; its success resets the count.
	if reverted, err := RecordEvaluation(t.Context(), h.fallback(), got.PolicyHash, ""); err != nil || reverted {
		t.Fatalf("success under the previous bundle: %v, %v", reverted, err)
	}

	// The next sync is offered version 12 again: it keeps version 11 and reports runtime_failure.
	example, err := os.ReadFile(examples + "state.request.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg := h.config("immediate")
	h.now = accepted.Add(3 * time.Hour)
	cfg.Transport = control
	cfg.State = func(context.Context) (DeviceState, error) {
		var s DeviceState
		return s, json.Unmarshal(example, &s)
	}
	if err := Sync(t.Context(), cfg); err != nil && !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("Sync: %v", err)
	}
	if !bytes.Equal(h.file(bundleFile), held) {
		t.Fatal("sync accepted the bundle version that failed at runtime")
	}
	if len(control.states) != 1 {
		t.Fatalf("%d state reports; want 1", len(control.states))
	}
	var sent DeviceState
	if err := json.Unmarshal(control.states[0], &sent); err != nil {
		t.Fatal(err)
	}
	rf := sent.Policy.RuntimeFailure
	if rf == nil || rf.RejectedBundleVersion == nil || *rf.RejectedBundleVersion != 12 {
		t.Fatalf("policy.runtime_failure = %s; want rejected_bundle_version 12", control.states[0])
	}
	if sent.Policy.LastError == nil || !strings.Contains(*sent.Policy.LastError, RejectionRuntimeFailure) {
		t.Fatalf("policy.last_error = %v; want %s", sent.Policy.LastError, RejectionRuntimeFailure)
	}
}

// TestFallbackKeepsBundle: no revert without three consecutive failures, for a bundle received more than 24 hours
// ago (also when a 304 sync checked it since), or without a previous bundle; other failure kinds do not count.
func TestFallbackKeepsBundle(t *testing.T) {
	cases := []struct {
		name     string
		after    time.Duration
		failures []string
		noPrev   bool
		check    time.Duration // when > 0, a sync answered 304 at accepted+check, before the failures
		refetch  bool          // the sync at accepted+check serves the same version again with 200
	}{
		{"success between failures", time.Hour, []string{FailureEvaluatorPanic, FailureDeadlineExceeded, "", FailureEvaluatorPanic, FailureDeadlineExceeded}, false, 0, false},
		{"other failure kinds", time.Hour, []string{"input_invalid", "log_write_failed", FailureEvaluatorPanic, "input_invalid", FailureEvaluatorPanic}, false, 0, false},
		{"bundle older than 24 hours", 25 * time.Hour, []string{FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic}, false, 0, false},
		{"no previous bundle", time.Hour, []string{FailureDeadlineExceeded, FailureDeadlineExceeded, FailureDeadlineExceeded}, true, 0, false},
		{"received more than 24 hours ago, checked since", 25 * time.Hour, []string{FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic}, false, 23 * time.Hour, false},
		{"received more than 24 hours ago, fetched again since", 25 * time.Hour, []string{FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic}, false, 23 * time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, control, _, accepted := fallbackHome(t)
			if tc.noPrev {
				if err := os.Remove(h.home + "/" + previousBundleFile); err != nil {
					t.Fatal(err)
				}
			}
			if tc.check > 0 {
				bundleReply := notModified()
				if tc.refetch {
					bundleReply = ok200(control.bundle)
				}
				if err := h.sync("timer", accepted.Add(tc.check), serveBoth(notModified(), bundleReply)); err != nil {
					t.Fatalf("sync at %v: %v", tc.check, err)
				}
			}
			current := h.file(bundleFile)
			hash := h.state().PolicyHash
			h.logs, h.now = nil, accepted.Add(tc.after)
			for i, f := range tc.failures {
				reverted, err := RecordEvaluation(t.Context(), h.fallback(), hash, f)
				if err != nil || reverted {
					t.Fatalf("call %d (%q): reverted = %v, err = %v", i, f, reverted, err)
				}
			}
			if !bytes.Equal(h.file(bundleFile), current) || len(h.logs) != 0 {
				t.Fatalf("the bundle changed or an event was logged: %+v", h.logs)
			}
		})
	}
}

// TestFallbackCountsPerPolicyHash: failures under another policy_hash start a new count.
func TestFallbackCountsPerPolicyHash(t *testing.T) {
	h, _, _, accepted := fallbackHome(t)
	h.now = accepted.Add(time.Hour)
	for i, hash := range []string{"sha256:a", "sha256:a", "sha256:b", "sha256:b"} {
		if reverted, err := RecordEvaluation(t.Context(), h.fallback(), hash, FailureEvaluatorPanic); err != nil || reverted {
			t.Fatalf("call %d: reverted = %v, err = %v", i, reverted, err)
		}
	}
}

// threeFailures records three evaluator panics under the held policy two hours after accepted.
func threeFailures(t *testing.T, h *syncHome, cfg FallbackConfig, accepted time.Time) (reverted bool, err error) {
	t.Helper()
	hash := h.state().PolicyHash
	h.logs, h.now = nil, accepted.Add(2*time.Hour)
	for range 3 {
		if reverted, err = RecordEvaluation(t.Context(), cfg, hash, FailureEvaluatorPanic); err != nil {
			return reverted, err
		}
	}
	return reverted, nil
}

// TestFallbackRevertRefused: a previous bundle that the pinned key set no longer verifies, or that does not
// compile, is never switched to. The held bundle, its policy_hash, the previous-bundle file and the version floor
// stay as they were, and no rejection is logged.
func TestFallbackRevertRefused(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(t *testing.T, h *syncHome, cfg *FallbackConfig)
	}{
		{"previous signed by a key that is not pinned", func(t *testing.T, h *syncHome, _ *FallbackConfig) {
			b := payloadOf[bundle.Bundle](t, h.file(previousBundleFile))
			if err := os.WriteFile(filepath.Join(h.home, previousBundleFile), sealWith(t, kidStranger, bundle.BundlePayloadType, b), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"previous does not compile", func(_ *testing.T, _ *syncHome, cfg *FallbackConfig) {
			compile := cfg.Compile
			cfg.Compile = func(ctx context.Context, held Held) (string, error) {
				if held.Bundle.BundleVersion == heldBundleVersion {
					return "", errors.New("does not compile")
				}
				return compile(ctx, held)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _, accepted := fallbackHome(t)
			cfg := h.fallback()
			tc.prepare(t, h, &cfg)
			current, previous, before := h.file(bundleFile), h.file(previousBundleFile), h.state()
			reverted, err := threeFailures(t, h, cfg, accepted)
			if err == nil || reverted {
				t.Fatalf("revert to an unusable previous bundle: reverted = %v, err = %v", reverted, err)
			}
			if !bytes.Equal(h.file(bundleFile), current) || !bytes.Equal(h.file(previousBundleFile), previous) {
				t.Fatal("a failed revert replaced the held bundle or the previous-bundle file")
			}
			if after := h.state(); after.PolicyHash != before.PolicyHash || after.BundleEtag != before.BundleEtag {
				t.Fatalf("a failed revert changed state/sync.json: %+v", after)
			}
			if len(h.logs) != 0 {
				t.Fatalf("events = %+v; want none", h.logs)
			}
			if refused, err := runtimeRejected(t.Context(), h.home, 12); err != nil || refused {
				t.Fatalf("a failed revert set the runtime version floor: %v, %v", refused, err)
			}
			f, err := readFailures(t.Context(), h.home)
			if err != nil || f.Count != 3 {
				t.Fatalf("failure count = %d, %v; want 3 kept", f.Count, err)
			}
		})
	}
}

// reportAfterSync runs one sync against control at now and returns its one device-state report.
func reportAfterSync(t *testing.T, h *syncHome, control *stateControl, now time.Time) DeviceState {
	t.Helper()
	example, err := os.ReadFile(examples + "state.request.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg := h.config("immediate")
	h.now, cfg.Transport = now, control
	cfg.State = func(context.Context) (DeviceState, error) {
		var s DeviceState
		return s, json.Unmarshal(example, &s)
	}
	if err := Sync(t.Context(), cfg); err != nil && !errors.Is(err, ErrRejected) {
		t.Fatalf("Sync: %v", err)
	}
	if len(control.states) != 1 {
		t.Fatalf("%d state reports; want 1", len(control.states))
	}
	var sent DeviceState
	if err := json.Unmarshal(control.states[0], &sent); err != nil {
		t.Fatal(err)
	}
	return sent
}

// TestFallbackRecoversAtNewerVersion: once the device accepts a version above the rejected one, it no longer
// reports runtime_failure, neither as policy.runtime_failure nor as last_error.
func TestFallbackRecoversAtNewerVersion(t *testing.T) {
	h, control, _, accepted := fallbackHome(t)
	if reverted, err := threeFailures(t, h, h.fallback(), accepted); err != nil || !reverted {
		t.Fatalf("revert: %v, %v", reverted, err)
	}
	b := payloadOf[bundle.Bundle](t, control.bundle)
	b.BundleVersion = 13
	control.bundle = sealWith(t, kidPinned, bundle.BundlePayloadType, b)
	sent := reportAfterSync(t, h, control, accepted.Add(3*time.Hour))
	if !bytes.Equal(h.file(bundleFile), control.bundle) {
		t.Fatal("version 13 was not accepted after the runtime rejection of version 12")
	}
	if sent.Policy.RuntimeFailure != nil || sent.Policy.LastError != nil {
		t.Fatalf("report after recovery: runtime_failure = %+v, last_error = %v; want neither", sent.Policy.RuntimeFailure, sent.Policy.LastError)
	}
}

// TestFallbackSecondFailingVersion: when the version that follows a rejected one fails at runtime too, the device
// reverts to the same previous verified bundle, and the new version is the rejected one.
func TestFallbackSecondFailingVersion(t *testing.T) {
	h, control, held, accepted := fallbackHome(t)
	if reverted, err := threeFailures(t, h, h.fallback(), accepted); err != nil || !reverted {
		t.Fatalf("revert of version 12: %v, %v", reverted, err)
	}
	b := payloadOf[bundle.Bundle](t, control.bundle)
	b.BundleVersion = 13
	control.bundle = sealWith(t, kidPinned, bundle.BundlePayloadType, b)
	again := accepted.Add(3 * time.Hour)
	reportAfterSync(t, h, control, again)
	if !bytes.Equal(h.file(bundleFile), control.bundle) || !bytes.Equal(h.file(previousBundleFile), held) {
		t.Fatal("version 13 was not accepted with version 11 kept as the previous bundle")
	}
	if reverted, err := threeFailures(t, h, h.fallback(), again); err != nil || !reverted {
		t.Fatalf("revert of version 13: %v, %v", reverted, err)
	}
	if !bytes.Equal(h.file(bundleFile), held) {
		t.Fatal("after version 13 failed the device does not hold version 11")
	}
	if refused, err := runtimeRejected(t.Context(), h.home, 13); err != nil || !refused {
		t.Fatalf("version 13 would be accepted again: refused = %v, err = %v", refused, err)
	}
}

// TestFallbackConcurrentFailures: hook processes that fail at the same time lose no count. On a loaded machine a call
// can wait longer than the lock's budget; it then returns an error and has counted nothing, so it is made again.
func TestFallbackConcurrentFailures(t *testing.T) {
	h, _, _, accepted := fallbackHome(t)
	// Without a previous bundle nothing reverts, so the count shows every failure.
	if err := os.Remove(filepath.Join(h.home, previousBundleFile)); err != nil {
		t.Fatal(err)
	}
	h.now = accepted.Add(time.Hour)
	cfg, hash := h.fallback(), h.state().PolicyHash
	const rounds, parallel = 5, 8
	for range rounds {
		start, errs := make(chan struct{}), make(chan error, parallel)
		for range parallel {
			go func() {
				<-start
				_, err := RecordEvaluation(context.Background(), cfg, hash, FailureEvaluatorPanic)
				for err != nil && err.Error() == "controlclient: runtime failure lock unavailable" {
					_, err = RecordEvaluation(context.Background(), cfg, hash, FailureEvaluatorPanic)
				}
				errs <- err
			}()
		}
		close(start)
		for range parallel {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
	if f, err := readFailures(t.Context(), h.home); err != nil || f.Count != rounds*parallel {
		t.Fatalf("failure count = %d, %v; want %d", f.Count, err, rounds*parallel)
	}
}

// TestFallbackWaitsForSync: while a sync runs, which writes the same bundle files and state/sync.json at its end,
// the device does not revert. The count is kept, and the next failure after the sync reverts.
func TestFallbackWaitsForSync(t *testing.T) {
	h, _, held, accepted := fallbackHome(t)
	current, before, hash := h.file(bundleFile), h.file("state/sync.json"), h.state().PolicyHash
	lock, err := fslock.Acquire(t.Context(), filepath.Join(h.home, "state", "sync.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reverted, err := threeFailures(t, h, h.fallback(), accepted)
	if err != nil || reverted {
		t.Errorf("third failure during a sync: reverted = %v, err = %v; want neither", reverted, err)
	}
	if !bytes.Equal(h.file(bundleFile), current) || !bytes.Equal(h.file("state/sync.json"), before) || len(h.logs) != 0 {
		t.Errorf("the fallback changed the state of a running sync; events = %+v", h.logs)
	}
	if err = lock.Release(); err != nil {
		t.Fatal(err)
	}
	if reverted, err = RecordEvaluation(t.Context(), h.fallback(), hash, FailureEvaluatorPanic); err != nil || !reverted {
		t.Fatalf("failure after the sync: reverted = %v, err = %v; want the revert", reverted, err)
	}
	if !bytes.Equal(h.file(bundleFile), held) {
		t.Fatal("after the sync the device does not hold the previous bundle")
	}
}

// TestFallbackNewVersionStartsCount: failures counted before sync accepted a new version do not count against it,
// also when its effective policy, and so its policy_hash, is the same.
func TestFallbackNewVersionStartsCount(t *testing.T) {
	h, _, _, accepted := fallbackHome(t)
	h.now = accepted.Add(time.Hour)
	hash := h.state().PolicyHash
	for range 2 {
		if _, err := RecordEvaluation(t.Context(), h.fallback(), hash, FailureEvaluatorPanic); err != nil {
			t.Fatal(err)
		}
	}
	if err := markReceived(t.Context(), h.home, h.now); err != nil {
		t.Fatal(err)
	}
	if reverted, err := RecordEvaluation(t.Context(), h.fallback(), hash, FailureEvaluatorPanic); err != nil || reverted {
		t.Fatalf("first failure under the new version: reverted = %v, err = %v", reverted, err)
	}
}

// TestReportRuntimeFailureKeepsOtherError: the runtime rejection is added to the report, and an error the report
// already carries is never replaced by it.
func TestReportRuntimeFailureKeepsOtherError(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFailures(t.Context(), home, runtimeFailures{PolicyHash: "sha256:a", RejectedBundleVersion: 12}); err != nil {
		t.Fatal(err)
	}
	var s DeviceState
	s.Policy.LastError = ptr("bundle rejected: signature")
	if err := reportRuntimeFailure(t.Context(), home, &s); err != nil {
		t.Fatal(err)
	}
	if s.Policy.LastError == nil || *s.Policy.LastError != "bundle rejected: signature" {
		t.Fatalf("last_error = %v; want the signature rejection kept", s.Policy.LastError)
	}
	if rf := s.Policy.RuntimeFailure; rf == nil || rf.RejectedBundleVersion == nil || *rf.RejectedBundleVersion != 12 {
		t.Fatalf("runtime_failure = %+v; want rejected_bundle_version 12", rf)
	}
	var none DeviceState
	if err := reportRuntimeFailure(t.Context(), home, &none); err != nil || none.Policy.LastError == nil || *none.Policy.LastError != "bundle rejected: "+RejectionRuntimeFailure {
		t.Fatalf("last_error without another error = %v, %v; want runtime_failure", none.Policy.LastError, err)
	}
}

// TestSyncAfterRuntimeRejection: while Control still offers the version that failed at runtime, every sync keeps the
// previous bundle and the rejection as last_error, but it is not a failed sync: Control answered and nothing is new.
// A document that fails verification in the same run is still an error.
func TestSyncAfterRuntimeRejection(t *testing.T) {
	h, control, held, accepted := fallbackHome(t)
	if reverted, err := threeFailures(t, h, h.fallback(), accepted); err != nil || !reverted {
		t.Fatalf("revert: %v, %v", reverted, err)
	}
	success := h.state().LastSuccessAt
	h.logs = nil
	for i := 3; i <= 5; i++ {
		if err := h.sync("manual", accepted.Add(time.Duration(i)*time.Hour), serveBoth(notModified(), ok200(control.bundle))); err != nil {
			t.Fatalf("sync %d with the rejected version still offered: %v", i, err)
		}
		st := h.state()
		if !bytes.Equal(h.file(bundleFile), held) || st.LastSuccessAt != success || st.BundleEtag != "" || !strings.Contains(string(h.file("state/sync.json")), "bundle rejected: "+RejectionRuntimeFailure) {
			t.Fatalf("sync %d: state %+v; want the previous bundle, the rejection and last_success_at %s", i, st, success)
		}
	}
	if len(h.logs) != 0 {
		t.Fatalf("events = %+v; want none: the rejection was logged at the revert", h.logs)
	}
	forged := sealWith(t, kidStranger, bundle.MembershipPayloadType, payloadOf[bundle.Membership](t, control.membership))
	if err := h.sync("manual", accepted.Add(6*time.Hour), serveBoth(ok200(forged), ok200(control.bundle))); !errors.Is(err, ErrRejected) {
		t.Fatalf("sync with a forged membership = %v; want ErrRejected", err)
	}
}

// TestFallbackInterrupted: a revert that stops after any of its steps leaves a state that the next evaluation or the
// next sync completes. The version that failed is never accepted again once the previous bundle is in place, and the
// rejection is logged.
func TestFallbackInterrupted(t *testing.T) {
	recovered := func(t *testing.T, h *syncHome, held []byte, previousHash string) {
		t.Helper()
		f, err := readFailures(t.Context(), h.home)
		if err != nil || f.RejectedBundleVersion != 12 || f.Count != 0 || f.BundleReceivedAt != "" {
			t.Fatalf("runtime failures = %+v, %v; want version 12 rejected and nothing pending", f, err)
		}
		if st := h.state(); st.PolicyHash != previousHash || st.BundleEtag != "" || !bytes.Equal(h.file(bundleFile), held) || len(h.file(previousBundleFile)) != 0 {
			t.Fatalf("state = %+v; want the previous bundle in force with hash %s", st, previousHash)
		}
		if len(h.logs) != 1 || h.logs[0].Rejection != RejectionRuntimeFailure || h.logs[0].Version != 12 {
			t.Fatalf("events = %+v; want one runtime_failure for version 12", h.logs)
		}
	}
	for _, by := range []string{"evaluation", "sync"} {
		for _, step := range []string{"marked", "bundle replaced", "state written"} {
			t.Run(step+", then "+by, func(t *testing.T) {
				// The hash of the previous policy, from a revert that is not interrupted.
				h, _, held, accepted := fallbackHome(t)
				if reverted, err := threeFailures(t, h, h.fallback(), accepted); err != nil || !reverted {
					t.Fatalf("revert: %v, %v", reverted, err)
				}
				previousHash := h.state().PolicyHash

				h, control, _, accepted := fallbackHome(t)
				hash := h.state().PolicyHash
				h.logs, h.now = nil, accepted.Add(2*time.Hour)
				f, err := readFailures(t.Context(), h.home)
				if err != nil {
					t.Fatal(err)
				}
				f.PolicyHash, f.Count, f.RejectedBundleVersion = hash, fallbackThreshold, 12
				if err = writeFailures(t.Context(), h.home, f); err != nil {
					t.Fatal(err)
				}
				if step != "marked" {
					if err = os.Rename(filepath.Join(h.home, previousBundleFile), filepath.Join(h.home, bundleFile)); err != nil {
						t.Fatal(err)
					}
				}
				if step == "state written" {
					// The log is the step after the state: its failure stops the revert there.
					cfg := h.fallback()
					cfg.Log = func(context.Context, func(event.Envelope) (event.Record, error)) error {
						return errors.New("log unavailable")
					}
					if _, err = RecordEvaluation(t.Context(), cfg, hash, FailureEvaluatorPanic); err == nil {
						t.Fatal("a rejection that was not logged is reported as done")
					}
				}
				if by == "sync" {
					if err = h.sync("manual", h.now, serveBoth(notModified(), ok200(control.bundle))); err != nil {
						t.Fatalf("Sync: %v", err)
					}
					if step == "marked" { // nothing was replaced: the held version stays until it fails again
						if refused, e := runtimeRejected(t.Context(), h.home, 12); e != nil || refused || !bytes.Equal(h.file(bundleFile), control.bundle) {
							t.Fatalf("refused = %v, %v; want version 12 still in force", refused, e)
						}
						return
					}
				} else if reverted, e := RecordEvaluation(t.Context(), h.fallback(), hash, FailureEvaluatorPanic); e != nil || !reverted {
					t.Fatalf("next failure: reverted = %v, %v", reverted, e)
				}
				recovered(t, h, held, previousHash)
			})
		}
	}
}
