// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"testing"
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

// TestHoldsEmptyOutsideBenchlock: a build without the tag benchlock measures nothing, so the accessor
// is empty however many records were appended.
func TestHoldsEmptyOutsideBenchlock(t *testing.T) {
	t.Parallel()

	if benchlockBuild() {
		t.Fatal("the unit-test build carries the tag benchlock; this test needs a build without it")
	}

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, nil)
	mustAppend(t, l, clk, day(24), "test.one")

	if got := l.Holds(); len(got) != 0 {
		t.Fatalf("Holds() = %v outside a benchlock build, want empty", got)
	}
}
