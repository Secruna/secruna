// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"errors"
	"io"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

const (
	// testNowVar sets the hook's clock in a benchlock build (guard-runtime §20.3).
	testNowVar = "SECRUNA_TEST_NOW"
	// tearPauseVar splits each log write with a pause in a benchlock build for the kill test (§20.3).
	tearPauseVar = "SECRUNA_TEST_TEAR_PAUSE"
	maxTearPause = time.Second
)

// benchlockActive reports whether this build honours SECRUNA_TEST_NOW and writes the lock hold
// times: a build with the tags benchlock and testkeys. The pipeline tests the constant TestKeys at
// its call site, so a release build drops the seam and the variable's name (SEC-7; the release
// check refuses "SECRUNA_TEST_").
func benchlockActive() bool {
	return keysets.TestKeys && benchlockBuild()
}

// benchlockBuild reports whether the binary was built with the tag benchlock. It is read from the
// build information because the structure check refuses a file that only another build compiles.
func benchlockBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-tags" && slices.Contains(strings.Split(s.Value, ","), "benchlock") {
			return true
		}
	}
	return false
}

// testClock returns the pipeline's clock: clock (time.Now in the hook), unless on is set and
// SECRUNA_TEST_NOW holds an RFC 3339 time; then a clock that starts there and advances with clock.
// An unparsable value is an error, never the real clock.
func testClock(on bool, env func(string) string, clock func() time.Time) (func() time.Time, error) {
	if !on {
		return clock, nil
	}
	v := env(testNowVar)
	if v == "" {
		return clock, nil
	}
	base, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return nil, errors.New("hook: " + testNowVar + " is not an RFC 3339 time")
	}
	start := clock()
	return func() time.Time { return base.Add(clock().Sub(start)) }, nil
}

// testTearPause reads SECRUNA_TEST_TEAR_PAUSE (0 to 1s); an unparsable or out-of-range value is
// an error, never silently ignored.
func testTearPause(env func(string) string) (time.Duration, error) {
	v := env(tearPauseVar)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 || d > maxTearPause {
		return 0, errors.New("hook: " + tearPauseVar + " is not a duration up to 1s")
	}
	return d, nil
}

// holdSource is the log's accessor of its lock hold times (*eventlog.Log).
type holdSource interface{ Holds() []time.Duration }

// writeHolds writes holds to stderr as one JSON line {"<key>":[ns,…]}.
func writeHolds(stderr io.Writer, key string, holds []time.Duration) {
	ns := make([]int64, 0, len(holds))
	for _, d := range holds {
		ns = append(ns, d.Nanoseconds())
	}
	raw, err := json.Marshal(map[string][]int64{key: ns})
	if err == nil {
		_, _ = stderr.Write(append(raw, '\n')) // measurement output only; the answer is unchanged
	}
}

// benchLines writes the diagnostic lines of one hook process: at most one failure line and one line of
// hold times, whether the pipeline ends or the watchdog ends the process.
type benchLines struct {
	mu           sync.Mutex
	stderr       io.Writer
	log          holdSource
	failed, held bool // the line is written
	count        int  // hold times on the line
}

func (b *benchLines) opened(l holdSource) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.log = l
}

// write writes the lines that are still missing. No kind is no failure.
func (b *benchLines) write(kind FailureKind, cause string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if kind != "" && !b.failed {
		b.failed = true
		line := map[string]string{"hook_failure": string(kind)}
		if cause != "" {
			line["cause"] = cause
		}
		_ = json.NewEncoder(b.stderr).Encode(line)
	}
	if b.held {
		return
	}
	b.held = true
	var holds []time.Duration
	if b.log != nil {
		holds = b.log.Holds()
	}
	b.count = len(holds)
	writeHolds(b.stderr, "lock_hold_ns", holds)
}

// writeAfter writes the hold times that followed those of the line.
func (b *benchLines) writeAfter() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.log == nil {
		return
	}
	if later := b.log.Holds(); len(later) > b.count {
		writeHolds(b.stderr, "lock_hold_after_ns", later[b.count:])
	}
}

// withBenchlock runs the pipeline. In a benchlock build (on) it sets the clock from SECRUNA_TEST_NOW
// and the split-write pause from SECRUNA_TEST_TEAR_PAUSE (unparsable: input_invalid, which blocks)
// and, after the pipeline appended, writes the log's lock hold times to stderr as one JSON line
// {"lock_hold_ns":[…]}. The holds of appends in the maintenance after the answer follow, once it
// ends, on a line {"lock_hold_after_ns":[…]}. When the watchdog ends the process, it writes the lines.
func withBenchlock(on bool, stderr io.Writer, in pipelineInputs, run func(pipelineInputs) answer) answer {
	if !on {
		return run(in)
	}
	now, err := testClock(true, in.env, in.now)
	if err != nil {
		return failure(FailureInputInvalid)
	}
	pause, err := testTearPause(in.env)
	if err != nil {
		return failure(FailureInputInvalid)
	}
	in.now = now
	in.tearPause = pause
	lines := &benchLines{stderr: stderr}
	in.opened = lines.opened
	if in.failures != nil {
		report := func(kind FailureKind) { lines.write(kind, "") }
		in.failures.reporter.Store(&report)
	}
	var first atomic.Pointer[FailureKind]
	in.failed = func(k FailureKind) { first.CompareAndSwap(nil, &k) }
	var timedOut atomic.Bool
	in.lockTimeout = func() { timedOut.Store(true) }
	out := run(in)
	reported := out.kind
	if kind := first.Load(); kind != nil {
		reported = *kind
	}
	cause := ""
	if reported == FailureLogNotWritable && timedOut.Load() {
		cause = "lock_timeout" // tells a record lost to lock contention apart from one lost to a write error (NFR-3.5)
	}
	lines.write(reported, cause)
	if after := out.after; after != nil {
		out.after = func() {
			after()
			lines.writeAfter()
		}
	}
	return out
}
