// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConcurrencyFailureDiagnostics(t *testing.T) {
	cfg := testConcurrency(t, oneMS, 7)
	spawn := cfg.Spawn
	cfg.Spawn = func(ctx context.Context, call hookCall) ([]time.Duration, error) {
		h, err := spawn(ctx, call)
		if err != nil || call.N != 7 {
			return h, err
		}
		return concurrencySample(sample{Exit: 2, Stderr: []byte("{\"lock_hold_ns\":[]}\n{\"hook_failure\":\"log_not_writable\"}\n")})
	}
	rep, err := runConcurrency(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := failureSummary(rep); got != "hook failures log_not_writable=1; missing records log_not_writable=1" {
		t.Fatalf("summary: %s", got)
	}
	if !strings.Contains(strings.Join(concurrencyViolations(rep), "\n"), "1 calls without a record") {
		t.Fatal("diagnostics concealed the missing record")
	}
}

func TestConcurrencySample(t *testing.T) {
	for _, tc := range []struct {
		name, stderr, reason string
		exit                 int
		bad                  bool
	}{
		{name: "success", stderr: "{\"lock_hold_ns\":[1000]}\n"},
		{name: "silent post failure", stderr: "{\"lock_hold_ns\":[]}\n{\"hook_failure\":\"policy_invalid\"}\n", reason: "policy_invalid"},
		{name: "unreported failure", stderr: "{\"lock_hold_ns\":[]}\n", exit: 2, reason: "unknown"},
		{name: "missing telemetry", exit: 2, reason: "unknown"},
		{name: "unknown kind", stderr: "{\"hook_failure\":\"unrecognised_kind\"}\n", bad: true},
		{name: "malformed", stderr: "{\"hook_failure\":\n", bad: true},
		{name: "lock timeout", stderr: "{\"lock_hold_ns\":[]}\n{\"cause\":\"lock_timeout\",\"hook_failure\":\"log_not_writable\"}\n", exit: 2, reason: "log_not_writable/lock_timeout"},
		{name: "unknown cause", stderr: "{\"cause\":\"unrecognised_cause\",\"hook_failure\":\"log_not_writable\"}\n", bad: true},
		{name: "cause of another kind", stderr: "{\"cause\":\"lock_timeout\",\"hook_failure\":\"policy_invalid\"}\n", bad: true},
		{name: "duplicate", stderr: "{\"hook_failure\":\"policy_invalid\"}\n{\"hook_failure\":\"policy_invalid\"}\n", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := concurrencySample(sample{Exit: tc.exit, Stderr: []byte(tc.stderr)})
			var failure *hookFailure
			if tc.bad {
				if err == nil || errors.As(err, &failure) || strings.Contains(err.Error(), "unrecognised_") {
					t.Fatalf("invalid telemetry: %v", err)
				}
			} else if tc.reason != "" {
				if !errors.As(err, &failure) || failure.reason != tc.reason {
					t.Fatalf("failure: %v", err)
				}
			} else if err != nil || !reflect.DeepEqual(h, []time.Duration{time.Microsecond}) {
				t.Fatalf("holds %v error %v", h, err)
			}
		})
	}
	rep := concurrencyReport{Workers: 1, Calls: 3, Failures: map[int]string{2: "policy_invalid", 0: "log_not_writable"}}
	rep.logScan.Calls = map[string]int{toolUseID(0): 1}
	if got := failureSummary(rep); got != "hook failures log_not_writable=1, policy_invalid=1; missing records policy_invalid=1, unknown=1" {
		t.Fatal(got)
	}
}

func TestConcurrencyRejectsRecordedFailure(t *testing.T) {
	rep := concurrencyReport{Workers: 1, Calls: 1, Failures: map[int]string{0: "policy_invalid"}}
	if !strings.Contains(strings.Join(concurrencyViolations(rep), "\n"), "1 hooks reported a failure") {
		t.Fatal("a recorded failure must still fail the concurrency gate")
	}
}
