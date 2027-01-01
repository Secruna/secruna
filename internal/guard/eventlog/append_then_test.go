// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestAppendThenRunsUnderTheLock: the callback runs once per append, in the hold that wrote the record: the lock is
// held, and the record and its head are written. A recovery record that the append writes first does not run it.
func TestAppendThenRunsUnderTheLock(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)
	mustAppend(t, l, clk, day(24), "test.a")

	const file = "2026-11-24.jsonl"

	f, err := os.OpenFile(filepath.Join(home, eventsDir, file), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.WriteString(`{"torn":`); err != nil {
		t.Fatal(err)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	runs := 0
	err = l.AppendThen(t.Context(), record(t, clk, day(24), "test.b"), func() {
		runs++

		if !lockHeld(t, home) {
			t.Error("the callback runs without the lock")
		}

		if n := len(lines(t, home, file)); n != 3 { // test.a, log.torn_tail, test.b
			t.Errorf("%d records when the callback runs, want 3", n)
		}

		if h := readHead(t, home); h.Seq != 3 {
			t.Errorf("the head names seq %d when the callback runs, want 3", h.Seq)
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	if runs != 1 {
		t.Errorf("the callback ran %d times, want 1", runs)
	}

	verifyIntact(t, home, 3)
}

// TestAppendThenSkippedOnFailure: a record that is not in the log, or whose head is not written, publishes nothing.
// A record that misses the lock is kept for the next holder instead (TestAppendThenSkippedWhenKept).
func TestAppendThenSkippedOnFailure(t *testing.T) {
	t.Parallel()

	for name, inject := range map[string]func(t *testing.T, l *Log){
		"write": func(_ *testing.T, l *Log) {
			open := l.open
			l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if strings.HasSuffix(name, fileSuffix) {
					return os.Open(name) // read-only, so that the write fails
				}

				return open(name, flag, perm)
			}
		},
		"head": func(_ *testing.T, l *Log) {
			l.stat = func(*os.File) (os.FileInfo, error) { return nil, errInjected }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clk := &testClock{now: day(24)}
			l := openLog(t, t.TempDir(), clk, nil)
			mustAppend(t, l, clk, day(24), "test.a")
			inject(t, l)

			err := l.AppendThen(t.Context(), record(t, clk, day(24), "test.b"), func() { t.Error("the callback ran") })
			if err == nil {
				t.Error("AppendThen with a fault succeeded")
			}
		})
	}
}

// TestAppendThenSkippedWhenKept: a record that does not get the lock within the budget is kept in
// events/pending for the next holder and Append returns nil, but the callback does not run: the record is
// not in the log yet, so nothing that belongs to it is published.
func TestAppendThenSkippedWhenKept(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, nil)
	mustAppend(t, l, clk, day(24), "test.a")

	lk, err := fslock.Acquire(t.Context(), l.path(eventsDir, lockFile), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = lk.Release() })

	l.cfg.Lock = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}

	if err := l.AppendThen(t.Context(), record(t, clk, day(24), "test.b"), func() { t.Error("the callback ran") }); err != nil {
		t.Fatalf("AppendThen of a kept record: %v", err)
	}

	if ents, err := os.ReadDir(l.pendingPath("")); err != nil || len(ents) != 1 {
		t.Errorf("%d waiting records (%v), want 1", len(ents), err)
	}
}
