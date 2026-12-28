// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestAppendOverwritesHeadInPlace: with an intact head, Append neither creates a temporary file nor
// renames one: both wait for the file system's journal, and the rename did so under the lock
// (NFR-3.5). The head keeps its file and its size, so a reader without the lock finds one whole
// object at every moment.
func TestAppendOverwritesHeadInPlace(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a") // creates the head

	path := filepath.Join(home, stateDir, headFile)

	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	renames := 0
	l.rename = func(oldpath, newpath string) error {
		renames++

		return os.Rename(oldpath, newpath)
	}

	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if strings.HasSuffix(name, ".tmp") {
			t.Errorf("Append created %s", filepath.Base(name))
		}

		return os.OpenFile(name, flag, perm)
	}

	for range 12 { // the sequence number grows by a digit on the way
		mustAppend(t, l, clk, day(24), "test.b")

		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		if !os.SameFile(before, after) || after.Size() != before.Size() {
			t.Fatalf("the head is another file or changed its size from %d to %d", before.Size(), after.Size())
		}
	}

	if renames != 0 {
		t.Errorf("%d renames, want none", renames)
	}

	if h := readHead(t, home); h.Seq != 13 {
		t.Errorf("head seq = %d, want 13", h.Seq)
	}

	verifyIntact(t, home, 13)
}

// TestAppendReplacesForeignHead: a head that another version wrote without padding is extended, and
// one longer than a head of this version is replaced as a whole, so no old byte is left behind.
func TestAppendReplacesForeignHead(t *testing.T) {
	t.Parallel()

	for name, pad := range map[string]int{"unpadded": 0, "longer": 3 * headSize} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")

			b, err := json.Marshal(readHead(t, home))
			if err != nil {
				t.Fatal(err)
			}

			b = append(b, strings.Repeat(" ", pad)...)
			if err := os.WriteFile(filepath.Join(home, stateDir, headFile), b, 0o600); err != nil {
				t.Fatal(err)
			}

			mustAppend(t, l, clk, day(24), "test.b")
			mustAppend(t, l, clk, day(24), "test.c")

			if h := readHead(t, home); h.Seq != 3 {
				t.Errorf("head seq = %d, want 3", h.Seq)
			}

			verifyIntact(t, home, 3)
		})
	}
}

// TestAppendFollowsReplacedHead: the head opened before the lock may be replaced by another file
// while Append waits (the first append of a home, a recovery, an older version of the binary).
// Append then uses the file that has the name now; writing to the old one would lose the head.
func TestAppendFollowsReplacedHead(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	path := filepath.Join(home, stateDir, headFile)
	other := openLog(t, home, clk, nil)

	mustAppend(t, other, clk, day(24), "test.a")

	held, err := fslock.Acquire(t.Context(), filepath.Join(home, eventsDir, lockFile), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}

	waited := false
	l := openLog(t, home, clk, func(c *Config) {
		c.Lock.Sleep = func(time.Duration) { // the first wait: Append has opened its files
			if waited {
				return
			}

			waited = true

			b, err := os.ReadFile(path)
			if err != nil {
				t.Error(err)
			}

			if err := os.WriteFile(path+".new", b, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp directory
				t.Error(err)
			}

			if err := os.Rename(path+".new", path); err != nil {
				t.Error(err)
			}

			if err := held.Release(); err != nil {
				t.Error(err)
			}

			mustAppend(t, other, clk, day(24), "test.b")
		}
	})

	mustAppend(t, l, clk, day(24), "test.c")

	if h := readHead(t, home); !waited || h.Seq != 3 {
		t.Errorf("waited %v, head seq = %d; want a wait and seq 3", waited, h.Seq)
	}

	verifyIntact(t, home, 3) // no recovery record either
}

// TestAppendLockBudget: LockBudget is asked at each append and replaces the fixed budget, so a hook
// keeps its record when the lock is held longer than the default budget and its deadline is not near.
func TestAppendLockBudget(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}

	var held *fslock.Lock

	now, asked := day(24), 0
	l := openLog(t, home, clk, func(c *Config) {
		c.LockBudget = func() time.Duration { asked++; return 1700 * time.Millisecond }
		c.Lock.Now = func() time.Time { return now }
		c.Lock.Sleep = func(d time.Duration) {
			now = now.Add(d)
			if held != nil && now.Sub(day(24)) > 3*fslock.DefaultBudget {
				_ = held.Release()
				held = nil
			}
		}
	})

	var err error
	if held, err = fslock.Acquire(t.Context(), filepath.Join(home, eventsDir, lockFile), fslock.Options{}); err != nil {
		t.Fatal(err)
	}

	if err := l.Append(t.Context(), record(t, clk, day(24), "test.a")); err != nil {
		t.Fatalf("Append with the lock free after 1.5 s of a 1.7 s budget: %v", err)
	}

	if asked != 1 {
		t.Errorf("LockBudget asked %d times, want once", asked)
	}

	verifyIntact(t, home, 1)
}

// TestAppendIgnoresForeignHeadFile: a head whose file is not the name of a daily file, or that is
// larger than a state file may be, is not trusted: the append recovers the head from the log
// (§8.1) and neither writes to nor syncs a file outside events/.
func TestAppendIgnoresForeignHeadFile(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		file string
		pad  int
	}{
		"sorts after the day":    {file: "zz/../../outside"},
		"sorts before the day":   {file: "../outside"},
		"date then a path":       {file: "2026-11-24.jsonl/../../outside"},
		"longer than a head":     {file: "zz/../../outside", pad: 3 * headSize},
		"not a daily file":       {file: "zz.jsonl"},
		"larger than state file": {file: "2026-11-24.jsonl", pad: maxState},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")

			foreign := []byte("not the log\n")
			paths := []string{filepath.Join(home, "outside"), filepath.Join(home, eventsDir, "zz.jsonl")}

			for _, path := range append(paths, filepath.Join(home, eventsDir, "zz")) {
				var err error
				if filepath.Base(path) == "zz" { // so that zz/.. resolves
					err = os.Mkdir(path, 0o700)
				} else {
					err = os.WriteFile(path, foreign, 0o600)
				}

				if err != nil {
					t.Fatal(err)
				}
			}

			h := readHead(t, home)
			h.File, h.Seq = tc.file, 7

			if tc.file != "2026-11-24.jsonl" {
				h.OffsetEnd = int64(len(foreign))
			} else {
				h.Seq = 1
			}

			b, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}

			b = append(b, strings.Repeat(" ", tc.pad)...)
			if err := os.WriteFile(filepath.Join(home, stateDir, headFile), b, 0o600); err != nil {
				t.Fatal(err)
			}

			var synced []string

			l.sync = func(f *os.File) error {
				synced = append(synced, filepath.Base(f.Name()))

				return nil
			}

			mustAppend(t, l, clk, day(24), "test.b")
			mustAppend(t, l, clk, day(25), "test.c") // a day change syncs the previous file

			for _, path := range paths {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
					t.Errorf("%s = %q (%v), want it unchanged", filepath.Base(path), got, err)
				}
			}

			for _, name := range synced {
				if name != "2026-11-24.jsonl" {
					t.Errorf("Append synced %s", name)
				}
			}

			if h := readHead(t, home); h.File != "2026-11-25.jsonl" || h.Seq != 3 {
				t.Errorf("head = %+v, want seq 3 in 2026-11-25.jsonl", h)
			}

			verifyIntact(t, home, 3)
		})
	}
}
