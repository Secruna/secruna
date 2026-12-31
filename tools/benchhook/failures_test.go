// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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

// helperSpawn runs the test binary as a hook that ends the way mode says (TestHelperProcess).
func helperSpawn(t *testing.T, mode string, timeout time.Duration) error {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	_, err = spawnHook(t.Context(), timeout, func(ctx context.Context) *exec.Cmd {
		if mode == "missing" {
			return exec.CommandContext(ctx, filepath.Join(t.TempDir(), "missing"))
		}
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "BENCHHOOK_HELPER="+mode)

		return cmd
	})

	return err
}

// TestHookEndClasses: a hook that ends without saying why is one of four classes, and each keeps what
// tells them apart: the exit code, the signal, the time and the end of stderr.
func TestHookEndClasses(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		mode, reason, signal, stderr string
		exit                         int
		timeout                      time.Duration
	}{
		{mode: "missing", reason: "start_failure", exit: -1, timeout: time.Minute, stderr: "no such file or directory"},
		{mode: "hang", reason: "benchhook_timeout", exit: -1, timeout: 200 * time.Millisecond},
		{mode: "kill", reason: "signal", signal: "killed", exit: -1, timeout: time.Minute},
		{mode: "crash", reason: "unknown", exit: 2, timeout: time.Minute, stderr: "goroutine 1 [running]"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()

			if runtime.GOOS == "windows" && tc.mode != "crash" {
				tc.signal, tc.stderr = "", "" // Windows has no signals and another text
				if tc.mode == "kill" {
					tc.reason, tc.exit = "unknown", 1
				}
			}

			var failure *hookFailure
			if err := helperSpawn(t, tc.mode, tc.timeout); !errors.As(err, &failure) || failure.end == nil {
				t.Fatalf("%v, want a failure with the end of the process", err)
			}

			end := failure.end
			if tc.mode == "hang" {
				end.Signal, end.Exit = "", -1 // how the kill shows depends on the system
			}
			if failure.reason != tc.reason || end.Exit != tc.exit || end.Signal != tc.signal || !strings.Contains(end.Stderr, tc.stderr) {
				t.Errorf("%s %+v, want %+v", failure.reason, *end, tc)
			}
			if tc.mode == "hang" && end.Elapsed < tc.timeout {
				t.Errorf("elapsed %v, want at least %v", end.Elapsed, tc.timeout)
			}
		})
	}
}

// TestStderrTail: at most the last 512 bytes are kept, without the lines of the instrumentation.
func TestStderrTail(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 600) + "end\n"
	if got := stderrTail([]byte(long + "{\"lock_hold_ns\":[1000]}\n")); len(got) != 512 || !strings.HasSuffix(got, "aend\n") {
		t.Errorf("tail of %d bytes: %q", len(got), got)
	}
}

// TestConcurrencyGoesOnAfterUnexplainedEnds: a hook that did not start, was killed or crashed is a failure
// of its call, not the end of the run, and the summary groups the calls by how they ended.
func TestConcurrencyGoesOnAfterUnexplainedEnds(t *testing.T) {
	t.Parallel()

	ends := map[int]*hookFailure{
		3:  {reason: "unknown", cause: errNoHoldLine, end: &hookEndState{Exit: 2, Elapsed: 2100 * time.Millisecond, Stderr: "text\n"}},
		9:  {reason: "unknown", cause: errNoHoldLine, end: &hookEndState{Exit: 2, Elapsed: 2300 * time.Millisecond, Stderr: "text\n"}},
		11: {reason: "unknown", cause: errNoHoldLine, end: &hookEndState{Exit: 2, Elapsed: 40 * time.Millisecond}},
		20: {reason: "signal", cause: errNoHoldLine, end: &hookEndState{Exit: -1, Signal: "killed", Elapsed: 5 * time.Millisecond}},
		30: {reason: "start_failure", cause: errNoHoldLine, end: &hookEndState{Exit: -1, Stderr: "too many open files"}},
	}
	cfg := testConcurrency(t, oneMS, -1)
	spawn := cfg.Spawn
	cfg.Spawn = func(ctx context.Context, call hookCall) ([]time.Duration, error) {
		if f := ends[call.N]; f != nil {
			return nil, f
		}
		return spawn(ctx, call)
	}
	rep, err := runConcurrency(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	if want := "hook failures signal=1, start_failure=1, unknown=3; missing records signal=1, start_failure=1, unknown=3"; failureSummary(rep) != want {
		t.Errorf("summary %q, want %q", failureSummary(rep), want)
	}

	want := []string{
		`signal ×1: exit -1, signal killed, 5-5 ms (before the 2000 ms hook deadline), stderr "" (first: call 20)`,
		`start_failure ×1: exit -1, signal none, 0-0 ms (before the 2000 ms hook deadline), stderr "too many open files" (first: call 30)`,
		`unknown ×1: exit 2, signal none, 40-40 ms (before the 2000 ms hook deadline), stderr "" (first: call 11)`,
		`unknown ×2: exit 2, signal none, 2100-2300 ms (at or after the 2000 ms hook deadline), stderr "text\n" (first: call 3)`,
	}
	if got := endSummary(rep); !reflect.DeepEqual(got, want) {
		t.Errorf("ends:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if v := strings.Join(concurrencyViolations(rep), "\n"); !strings.Contains(v, "5 hooks reported a failure") {
		t.Errorf("violations %q", v)
	}
}
