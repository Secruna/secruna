// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// holdLock takes the lock of the log in home, as another process does.
func holdLock(t *testing.T, home string) *fslock.Lock {
	t.Helper()

	lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}

	return lk
}

// pendingNames returns the names in events/pending of home; none when it does not exist.
func pendingNames(t *testing.T, home string) []string {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(home, "events", "pending"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}

	return out
}

// codes returns the error codes of the records of one daily file, in log order.
func codes(t *testing.T, home, file string) []string {
	t.Helper()

	var out []string
	for _, ev := range lines(t, home, file) {
		if ev.Error != nil {
			out = append(out, ev.Error.Code)
		}
	}

	return out
}

// blockPending puts a file where events/pending belongs, so that no record can wait there.
func blockPending(t *testing.T, home string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(home, "events", "pending"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// shortWait is a log whose appends give up on the lock almost at once.
func shortWait(c *Config) { c.Lock.Budget = time.Nanosecond }

// TestAppendKeepsRecordPastLockBudget: a lock held for the whole budget does not drop the record. It
// waits in events/pending, and the next holder appends the waiting records in their order and then
// its own; the chain stays intact (NFR-3.5).
func TestAppendKeepsRecordPastLockBudget(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, shortWait)

	mustAppend(t, l, clk, day(24), "test.a")

	held := holdLock(t, home)
	mustAppend(t, l, clk, day(24).Add(2*time.Second), "test.c") // the later one waits first
	mustAppend(t, l, clk, day(24).Add(time.Second), "test.b")

	verifyIntact(t, home, 1)

	if got := pendingNames(t, home); len(got) != 2 {
		t.Fatalf("waiting records %q, want 2", got)
	}

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}

	before := len(l.Holds())
	mustAppend(t, l, clk, day(24).Add(3*time.Second), "test.d")

	if got, want := codes(t, home, "2026-11-24.jsonl"), []string{"test.a", "test.b", "test.c", "test.d"}; !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}

	verifyIntact(t, home, 4)

	if got := pendingNames(t, home); len(got) != 0 {
		t.Errorf("still waiting after the append: %q", got)
	}

	if n := len(l.Holds()) - before; benchlockBuild() && n != 3 {
		t.Errorf("%d hold times for three appended records", n)
	}
}

// TestAppendKeepsRecordWhenContextEnds: the caller's deadline during the wait keeps the record too.
func TestAppendKeepsRecordWhenContextEnds(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	ctx, cancel := context.WithCancel(t.Context())
	l := openLog(t, home, clk, func(c *Config) {
		c.Lock.Budget = time.Hour
		c.Lock.Sleep = func(time.Duration) { cancel() }
	})
	held := holdLock(t, home)

	if err := l.Append(ctx, record(t, clk, day(24), "test.a")); err != nil {
		t.Fatalf("Append whose context ended: %v", err)
	}

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}

	mustAppend(t, l, clk, day(24), "test.b")
	verifyIntact(t, home, 2)
}

// TestAppendReportsKeptRecord: Kept names the record as soon as it is saved, while the append still waits for
// the lock, so that a caller at its deadline knows that the record is not lost. An append that gets the lock
// at once does not call it.
func TestAppendReportsKeptRecord(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	held := (*fslock.Lock)(nil)

	var kept []string

	l := openLog(t, home, clk, func(c *Config) {
		c.Lock.Budget = time.Second
		c.Kept = func(id string) {
			kept = append(kept, id)
			if len(pendingNames(t, home)) != 1 {
				t.Error("Kept was called before the record was saved")
			}
			_ = held.Release() // the append still waits: it gets the lock now
		}
	})

	mustAppend(t, l, clk, day(24), "test.a")

	if len(kept) != 0 {
		t.Fatalf("Kept named %q without a wait", kept)
	}

	held = holdLock(t, home)
	rec := record(t, clk, day(24), "test.b")

	if err := l.Append(t.Context(), rec); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(kept, []string{rec.ID}) {
		t.Fatalf("Kept named %q, want %q once", kept, rec.ID)
	}

	verifyIntact(t, home, 2)
}

// TestAppendWithEndedContextSavesAtOnce: a caller past its deadline is about to end. Its record is saved
// without a file opened for an append that cannot take place.
func TestAppendWithEndedContextSavesAtOnce(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	opened := 0
	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		opened++

		return os.OpenFile(name, flag, perm)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := l.Append(ctx, record(t, clk, day(24), "test.b")); err != nil {
		t.Fatal(err)
	}

	if n := len(pendingNames(t, home)); n != 1 || opened != 0 {
		t.Errorf("%d waiting records after %d opened files, want 1 after 0", n, opened)
	}

	mustAppend(t, l, clk, day(24), "test.c")
	verifyIntact(t, home, 3)
}

// TestAppendWaitsOnAfterSpooling: a record that waits in events/pending is appended once, by its own
// writer when the lock comes free within the budget.
func TestAppendWaitsOnAfterSpooling(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	held := (*fslock.Lock)(nil)
	l := openLog(t, home, clk, func(c *Config) {
		c.Lock.Budget = time.Hour
		c.Lock.Sleep = func(d time.Duration) {
			time.Sleep(d)
			if held != nil && len(pendingNames(t, home)) > 0 {
				_ = held.Release()
				held = nil
			}
		}
	})
	held = holdLock(t, home)

	mustAppend(t, l, clk, day(24), "test.a")

	if held != nil {
		t.Fatal("the record never waited in events/pending")
	}

	verifyIntact(t, home, 1)
}

// TestAppendSpoolsUnderContention: many writers with hardly any budget lose no record and write none
// twice; one more append takes what still waits.
func TestAppendSpoolsUnderContention(t *testing.T) {
	t.Parallel()

	const writers, each = 8, 20

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	openLog(t, home, clk, nil) // creates the directories

	var wg sync.WaitGroup
	for range writers {
		l := openLog(t, home, clk, shortWait)
		wg.Go(func() {
			for range each {
				rec, err := event.NewError(event.Envelope{ID: clk.NewID(), TS: day(24), Version: "0.1.0-test"}, schema.EventError{Code: "test.a"})
				if err == nil {
					err = l.Append(t.Context(), rec)
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()

	total := writers * each
	for l := openLog(t, home, clk, nil); ; total++ {
		mustAppend(t, l, clk, day(24), "test.last")
		if len(pendingNames(t, home)) == 0 {
			total++

			break
		}
	}

	verifyIntact(t, home, total)

	seen := map[string]bool{}
	for _, ev := range lines(t, home, "2026-11-24.jsonl") {
		if seen[ev.ID] {
			t.Errorf("record %s is in the log twice", ev.ID)
		}
		seen[ev.ID] = true
	}
}

// TestAppendAfterCrashWhileDraining: a holder that was killed between marking a waiting record and
// removing it leaves the mark. The next holder looks for the record in the log: it is appended when
// it is missing, and only removed when it is there.
func TestAppendAfterCrashWhileDraining(t *testing.T) {
	t.Parallel()

	for _, logged := range []bool{false, true} {
		home := t.TempDir()
		clk := &testClock{now: day(24)}
		l := openLog(t, home, clk, shortWait)
		rec := record(t, clk, day(24), "test.a")

		held := holdLock(t, home)
		if err := l.Append(t.Context(), rec); err != nil {
			t.Fatal(err)
		}

		names := pendingNames(t, home)
		if len(names) != 1 {
			t.Fatalf("waiting records %q, want 1", names)
		}

		dir := filepath.Join(home, "events", "pending")
		saved, err := os.ReadFile(filepath.Join(dir, names[0]))
		if err != nil {
			t.Fatal(err)
		}

		if err := errors.Join(os.Remove(filepath.Join(dir, names[0])), held.Release()); err != nil {
			t.Fatal(err)
		}

		if logged {
			if err := l.Append(t.Context(), rec); err != nil {
				t.Fatal(err)
			}
		}

		if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, names[0]+begunSuffix), saved, 0o600)); err != nil { //nolint:gosec // G703: a name read from the temporary directory of this test.
			t.Fatal(err)
		}

		mustAppend(t, l, clk, day(24), "test.b")

		if got, want := codes(t, home, "2026-11-24.jsonl"), []string{"test.a", "test.b"}; !slices.Equal(got, want) {
			t.Errorf("record in the log %v: records %q, want %q", logged, got, want)
		}

		if got := pendingNames(t, home); len(got) != 0 {
			t.Errorf("record in the log %v: still waiting %q", logged, got)
		}

		verifyIntact(t, home, 2)
	}
}

// TestAppendSetsInvalidPendingFileAside: a file in events/pending that is no record stops no append and
// does not vanish: it is kept under another name and the log says so, once.
func TestAppendSetsInvalidPendingFileAside(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"not JSON": "{", "not a record": "{}", "too large": strings.Repeat(" ", maxLine+1),
	} {
		home := t.TempDir()
		clk := &testClock{now: day(24)}
		l := openLog(t, home, clk, nil)

		dir := filepath.Join(home, "events", "pending")
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "x"+pendingSuffix), []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}

		mustAppend(t, l, clk, day(24), "test.a")
		mustAppend(t, l, clk, day(24), "test.b")

		if got, want := codes(t, home, "2026-11-24.jsonl"), []string{"log.pending_invalid", "test.a", "test.b"}; !slices.Equal(got, want) {
			t.Errorf("%s: records %q, want %q", name, got, want)
		}

		if got, want := pendingNames(t, home), []string{"x" + pendingSuffix + ".invalid"}; !slices.Equal(got, want) {
			t.Errorf("%s: files %q, want %q", name, got, want)
		}

		verifyIntact(t, home, 3)
	}
}

// TestPendingRecordKeepsItsBytes: a record that waited is sealed to the line it would have had.
func TestPendingRecordKeepsItsBytes(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	rec := record(t, clk, day(24), "test.a")
	size := int64(0)
	rec.Error.BytesDiscarded = &size

	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}

	back, err := parsePending(raw)
	if err != nil {
		t.Fatal(err)
	}

	a, aerr := prepare(rec)
	b, berr := prepare(back)
	if err := errors.Join(aerr, berr); err != nil {
		t.Fatal(err)
	}

	if string(a.line) != string(b.line) || string(a.tail) != string(b.tail) {
		t.Errorf("lines differ:\n%s%s\n%s%s", a.line, a.tail, b.line, b.tail)
	}
}

// TestPruneAppendsPendingRecords: the daily retention run takes the waiting records as well.
func TestPruneAppendsPendingRecords(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, shortWait)

	held := holdLock(t, home)
	mustAppend(t, l, clk, day(24), "test.a")

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}

	if _, err := l.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}

	verifyIntact(t, home, 1)

	if got := pendingNames(t, home); len(got) != 0 {
		t.Errorf("still waiting after Prune: %q", got)
	}
}
