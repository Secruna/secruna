// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/event"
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

// injectedPanic is the fault of the test build: an evaluation that panics, recovered as the hook recovers it
// (guard-runtime §9.2) and reported as an evaluator_panic failure.
func injectedPanic() (failure string) {
	defer func() {
		if recover() != nil {
			failure = FailureEvaluatorPanic
		}
	}()
	var evaluate func()
	evaluate() // a nil function: the panic a broken evaluator raises
	return ""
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

// TestFallbackThreeFailures: three consecutive evaluator panics under a bundle received less than 24 hours ago
// revert the device to the previous verified bundle, log guard.bundle.rejected with runtime_failure, and the next
// sync reports runtime_failure to Control and does not accept the rejected version again.
func TestFallbackThreeFailures(t *testing.T) {
	h, control, held, accepted := fallbackHome(t)
	hash := h.state().PolicyHash
	h.logs = nil
	h.now = accepted.Add(2 * time.Hour)
	for i := 1; i <= 3; i++ {
		failure := injectedPanic()
		if failure != FailureEvaluatorPanic {
			t.Fatalf("the injected panic was not recovered as %s: %q", FailureEvaluatorPanic, failure)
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
	}{
		{"success between failures", time.Hour, []string{FailureEvaluatorPanic, FailureDeadlineExceeded, "", FailureEvaluatorPanic, FailureDeadlineExceeded}, false, 0},
		{"other failure kinds", time.Hour, []string{"input_invalid", "log_write_failed", FailureEvaluatorPanic, "input_invalid", FailureEvaluatorPanic}, false, 0},
		{"bundle older than 24 hours", 25 * time.Hour, []string{FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic}, false, 0},
		{"no previous bundle", time.Hour, []string{FailureDeadlineExceeded, FailureDeadlineExceeded, FailureDeadlineExceeded}, true, 0},
		{"received more than 24 hours ago, checked since", 25 * time.Hour, []string{FailureEvaluatorPanic, FailureEvaluatorPanic, FailureEvaluatorPanic}, false, 23 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _, accepted := fallbackHome(t)
			if tc.noPrev {
				if err := os.Remove(h.home + "/" + previousBundleFile); err != nil {
					t.Fatal(err)
				}
			}
			if tc.check > 0 {
				if err := h.sync("timer", accepted.Add(tc.check), serveBoth(notModified(), notModified())); err != nil {
					t.Fatalf("304 sync: %v", err)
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
