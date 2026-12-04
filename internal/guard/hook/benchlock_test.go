// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
)

// realNow stands in for time.Now: the unit tests use no real clock.
func realNow() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) }

func testNowEnv(v string) func(string) string {
	return func(key string) string {
		if key == testNowVar {
			return v
		}
		return ""
	}
}

// movingClock is an injected clock that the test advances.
type movingClock struct{ t time.Time }

func (c *movingClock) now() time.Time { return c.t }

// TestReleaseBuildIgnoresTestNow: a build that is not a benchlock build
// (this unit-test build, like a release build) keeps its real clock although SECRUNA_TEST_NOW is set,
// both in the clock selection and through the seam the pipeline calls.
func TestReleaseBuildIgnoresTestNow(t *testing.T) {
	t.Parallel()

	if benchlockActive() {
		t.Fatal("the unit-test build honours SECRUNA_TEST_NOW; it must not")
	}

	env := testNowEnv("2001-01-01T23:59:59Z")
	clock := realNow

	now, err := testClock(false, env, clock)
	if err != nil || now == nil || !now().Equal(realNow()) {
		t.Fatalf("testClock(off) gave an error %v or a clock other than the real one", err)
	}

	var seen time.Time
	var stderr bytes.Buffer
	withBenchlock(benchlockActive(), &stderr, pipelineInputs{env: env, now: clock}, func(in pipelineInputs) answer {
		seen = in.now()
		if in.opened != nil {
			t.Error("a build without benchlock installs the hold-time hook")
		}
		return answer{}
	})

	if !seen.Equal(realNow()) {
		t.Fatalf("the pipeline ran with the clock at %v, want the real clock %v", seen, realNow())
	}

	if stderr.Len() != 0 {
		t.Fatalf("a build without benchlock wrote %q to stderr, want nothing", stderr.String())
	}
}

// TestTestNowMovesTheClock: in a benchlock build the clock starts at SECRUNA_TEST_NOW and advances with
// the real clock, so a hook can be placed just before a UTC midnight and cross it.
func TestTestNowMovesTheClock(t *testing.T) {
	t.Parallel()

	clk := &movingClock{t: realNow()}
	now, err := testClock(true, testNowEnv("2026-11-30T23:59:59.5Z"), clk.now)
	if err != nil {
		t.Fatalf("testClock: %v", err)
	}

	base := time.Date(2026, 11, 30, 23, 59, 59, 500_000_000, time.UTC)
	if got := now(); !got.Equal(base) {
		t.Fatalf("now() = %v, want %v", got, base)
	}

	clk.t = clk.t.Add(time.Second)
	if got := now(); !got.Equal(base.Add(time.Second)) || got.Day() != 1 {
		t.Fatalf("now() after one second = %v, want %v (the next day)", got, base.Add(time.Second))
	}
}

// TestTestNowAbsentKeepsTheClock: a benchlock build without the variable uses the real clock.
func TestTestNowAbsentKeepsTheClock(t *testing.T) {
	t.Parallel()

	now, err := testClock(true, testNowEnv(""), realNow)
	if err != nil || !now().Equal(realNow()) {
		t.Fatalf("testClock without the variable gave an error %v or a clock other than the real one", err)
	}
}

// TestTestNowUnparsableRefuses (S3): a value that is not RFC 3339 is refused through the failure path
// (input_invalid, which blocks); the hook never falls back to the real clock in silence.
func TestTestNowUnparsableRefuses(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"tomorrow", "2026-11-30", "2026-11-30T25:00:00Z", "1764547199", strings.Repeat("9", 4096)} {
		if _, err := testClock(true, testNowEnv(v), realNow); err == nil {
			t.Errorf("testClock(%.20q) accepted the value", v)
		}

		var stderr bytes.Buffer
		out := withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(v), now: realNow}, func(pipelineInputs) answer {
			t.Errorf("the pipeline ran with SECRUNA_TEST_NOW=%.20q", v)
			return answer{}
		})

		if out.kind != FailureInputInvalid {
			t.Errorf("SECRUNA_TEST_NOW=%.20q: answer kind %q, want %q", v, out.kind, FailureInputInvalid)
		}

		if strings.Contains(stderr.String(), v[:min(len(v), 8)]) {
			t.Errorf("the refusal echoes the value: %q", stderr.String())
		}
	}
}

// TestBenchlockWritesHoldTimes: after the append the seam writes the log's hold times to stderr as
// one JSON line (§20.3); this build measures none, so the list is empty but present.
func TestBenchlockWritesHoldTimes(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	var stderr bytes.Buffer
	withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(in pipelineInputs) answer {
		log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: chainID(home), OS: runtime.GOOS, Version: "0.1.0-test", Now: in.now, NewID: func() string { return "evt_0000000000000000000000000a" }})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		in.opened(log)
		return answer{}
	})

	if got, want := stderr.String(), `{"lock_hold_ns":[]}`+"\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}
