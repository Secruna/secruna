// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// lockHeld reports whether another holder has the lock of the log in home.
func lockHeld(t *testing.T, home string) bool {
	t.Helper()

	lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"),
		fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
	if err != nil {
		return true
	}

	_ = lk.Release()

	return false
}

// tmpFiles returns the temporary files left in the state directory of home.
func tmpFiles(t *testing.T, home string) []string {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(home, "state"))
	if err != nil {
		t.Fatal(err)
	}

	var out []string

	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			out = append(out, e.Name())
		}
	}

	return out
}

// TestAppendOpensFilesBeforeLock: when the head is intact and the record stays in the same daily
// file, Append opens that file and the head before it takes the lock. Under the lock it only
// reads the head, seals and writes the record and overwrites the head, so
// that the lock is held for as few file system operations as possible (NFR-3.5). No temporary
// file is left behind, also when the lock is not acquired.
func TestAppendOpensFilesBeforeLock(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) {
		c.Lock = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	})

	mustAppend(t, l, clk, day(24), "test.a") // creates the daily file

	var opened []string

	var underLock []string

	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		opened = append(opened, filepath.Base(name))
		if lockHeld(t, home) {
			underLock = append(underLock, filepath.Base(name))
		}

		return os.OpenFile(name, flag, perm)
	}

	mustAppend(t, l, clk, day(24), "test.b")

	if len(opened) == 0 || len(underLock) != 0 {
		t.Errorf("opened %q, of them under the lock %q; want the daily file and the head opened, none under the lock",
			opened, underLock)
	}

	verifyIntact(t, home, 2)

	if left := tmpFiles(t, home); len(left) != 0 {
		t.Errorf("temporary files left after an append: %q", left)
	}

	blockPending(t, home) // the record cannot wait there: the lock timeout is an error

	lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}

	err = l.Append(t.Context(), record(t, clk, day(24), "test.c"))
	_ = lk.Release()

	if !errors.Is(err, ErrNotWritable) {
		t.Fatalf("Append with the lock held elsewhere: %v, want ErrNotWritable", err)
	}

	if left := tmpFiles(t, home); len(left) != 0 {
		t.Errorf("temporary files left after a lock timeout: %q", left)
	}

	verifyIntact(t, home, 2)
}

// TestPruneRemovesStaleHeadTemporaries: a hook killed between creating the head's temporary file
// and renaming it leaves the file behind; Prune deletes such files once they are an hour older
// than the head and keeps younger ones, which a live append may still be about to rename. The age
// is taken from file times only: the log's clock may be far from the file system's (a clock set
// ahead must not delete the files of appends waiting for the lock).
func TestPruneRemovesStaleHeadTemporaries(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	info, err := os.Stat(filepath.Join(home, "state", "chain-head.json"))
	if err != nil {
		t.Fatal(err)
	}

	clk.set(info.ModTime().Add(48 * time.Hour)) // the log's clock far ahead of the file times

	for name, age := range map[string]time.Duration{
		"chain-head.json.101-1.tmp": 2 * time.Hour,
		"chain-head.json.102-1.tmp": time.Minute,
	} {
		path := filepath.Join(home, "state", name)
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}

		mtime := info.ModTime().Add(-age)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := l.Prune(t.Context()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	if got, want := tmpFiles(t, home), []string{"chain-head.json.102-1.tmp"}; !slices.Equal(got, want) {
		t.Errorf("temporary files after Prune = %q, want %q", got, want)
	}

	verifyIntact(t, home, 1)
}

// TestAppendSeveralLogsInOneProcess: several Logs of the same home in one process append in
// parallel without losing a record. Their head temporary files must not share a name, or one
// append's rename removes the file another append is about to rename (NFR-3.5).
func TestAppendSeveralLogsInOneProcess(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}

	const n = 8

	var wg sync.WaitGroup

	errs := make([]error, n)

	for i := range n {
		l := openLog(t, home, clk, nil)

		wg.Add(1)

		go func() {
			defer wg.Done()

			errs[i] = l.Append(t.Context(), record(t, clk, day(24), "bench.parallel"))
		}()
	}

	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		t.Fatalf("Append: %v", err)
	}

	verifyIntact(t, home, n)

	if left := tmpFiles(t, home); len(left) != 0 {
		t.Fatalf("temporary files left = %q, want none", left)
	}
}
