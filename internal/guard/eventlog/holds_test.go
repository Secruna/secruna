// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestHoldsReturnsACopy: the accessor of the benchlock hold times (§8.5, §20.3) gives one value per
// append and a copy, so that a caller cannot change what the log measured.
func TestHoldsReturnsACopy(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, nil)
	l.recordHolds = true

	mustAppend(t, l, clk, day(24), "test.one")
	mustAppend(t, l, clk, day(24), "test.two")

	got := l.Holds()
	if len(got) != 2 || got[0] <= 0 || got[1] <= 0 {
		t.Fatalf("Holds() = %v, want two positive hold times", got)
	}

	got[0] = -1
	if again := l.Holds(); again[0] == -1 {
		t.Fatalf("Holds() returned the log's own slice: a change by the caller is visible (%v)", again)
	}
}

// untagged checks that Open took the instrumentation of l from the build tag, then makes l behave as
// in a build without the tag, so that the whole package also passes with -tags benchlock, the build
// that enforces the bound on the lock hold time.
func untagged(t *testing.T, l *Log) {
	t.Helper()

	if l.recordHolds != benchlockBuild() {
		t.Fatalf("recordHolds = %v in a build with benchlock = %v", l.recordHolds, benchlockBuild())
	}

	l.recordHolds = false
}

// TestHoldsEmptyOutsideBenchlock: a build without the tag benchlock measures nothing, so the accessor
// is empty however many records were appended.
func TestHoldsEmptyOutsideBenchlock(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, nil)
	untagged(t, l)
	mustAppend(t, l, clk, day(24), "test.one")

	if got := l.Holds(); len(got) != 0 {
		t.Fatalf("Holds() = %v outside a benchlock build, want empty", got)
	}
}

// TestTearPauseSplitsTheWrite: in a benchlock build a TearPause writes the record line in two
// writes with the pause between, so that a SIGKILL in the pause leaves a torn tail (§8.6, §20.3).
// During the pause the daily file ends with a part of a line; after it, with the whole line.
func TestTearPauseSplitsTheWrite(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.TearPause = 25 * time.Millisecond })
	l.recordHolds = true

	var paused []time.Duration
	l.sleep = func(d time.Duration) {
		paused = append(paused, d)
		b, err := os.ReadFile(filepath.Join(home, "events", "2026-11-24.jsonl"))
		if err != nil || len(b) == 0 || bytes.HasSuffix(b, []byte("\n")) {
			t.Errorf("during the pause the file is %q (%v), want a part of a line", b, err)
		}
	}

	mustAppend(t, l, clk, day(24), "test.one")

	if len(paused) != 1 || paused[0] != 25*time.Millisecond {
		t.Fatalf("pauses %v, want one of 25ms", paused)
	}

	if got := lines(t, home, "2026-11-24.jsonl"); len(got) != 1 {
		t.Fatalf("%d records after the pause, want 1", len(got))
	}
}

// TestTearPauseIgnoredOutsideBenchlock: a build without the tag benchlock never splits a write,
// whatever the config says.
func TestTearPauseIgnoredOutsideBenchlock(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, func(c *Config) { c.TearPause = time.Second })
	untagged(t, l)
	l.sleep = func(time.Duration) { t.Error("a build without benchlock paused inside its write") }

	mustAppend(t, l, clk, day(24), "test.one")
}
