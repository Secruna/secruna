// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestAppendReadsHeadOnce: an append to a warm log opens the daily file and the head, once each, and
// does not read the head a second time by its name: a hook appends once per process, so every file
// system operation of an append is paid on every tool call (NFR-3.1).
func TestAppendReadsHeadOnce(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a") // creates the daily file and the head

	var opened, read []string

	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		opened = append(opened, filepath.Base(name))

		return os.OpenFile(name, flag, perm)
	}
	l.readState = func(home, name string) ([]byte, error) {
		read = append(read, name)

		return readState(home, name)
	}

	mustAppend(t, l, clk, day(24), "test.b")

	if diff := cmp.Diff([]string{"2026-11-24.jsonl", headFile}, opened); diff != "" {
		t.Errorf("files opened by one append (-want +got):\n%s", diff)
	}

	if len(read) != 0 {
		t.Errorf("one append also read %q by name, want no such read", read)
	}

	verifyIntact(t, home, 2)
}

// preflushByName is preflush as it was when it read the head by its name on every append: the oracle
// of TestPreflushMatchesReadByName.
func preflushByName(l *Log, recFile string) head {
	b, err := readState(l.cfg.Home, headFile)
	var h head
	if err != nil || json.Unmarshal(b, &h) != nil || !isDayFile(h.File) || recFile <= h.File {
		return head{}
	}
	info, err := os.Stat(l.path(eventsDir, h.File))
	if err != nil || info.Size() != h.OffsetEnd || l.syncFile(h.File) != nil {
		return head{}
	}
	return h
}

// TestPreflushMatchesReadByName: preflush, given the head that stage read, syncs the same files and
// returns the same head as a separate read of the head by its name, for every kind of stored head.
func TestPreflushMatchesReadByName(t *testing.T) {
	t.Parallel()

	compact := func(t *testing.T, b []byte, pad int) []byte { // the head as another version may write it
		t.Helper()

		var h head
		if err := json.Unmarshal(b, &h); err != nil {
			t.Fatal(err)
		}

		out, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}

		return append(out, strings.Repeat(" ", pad)...)
	}

	for name, edit := range map[string]func(t *testing.T, b []byte) []byte{
		"own":        func(_ *testing.T, b []byte) []byte { return b },
		"compact":    func(t *testing.T, b []byte) []byte { return compact(t, b, 0) },
		"larger":     func(t *testing.T, b []byte) []byte { return compact(t, b, 2*headSize) },
		"too large":  func(t *testing.T, b []byte) []byte { return compact(t, b, maxState) },
		"absent":     func(*testing.T, []byte) []byte { return nil },
		"empty":      func(*testing.T, []byte) []byte { return []byte{} },
		"unparsable": func(_ *testing.T, b []byte) []byte { return b[:len(b)/2] },
		"other file": func(_ *testing.T, b []byte) []byte {
			return []byte(strings.Replace(string(b), "2026-11-24", "../../../x", 1))
		},
		"other size": func(_ *testing.T, b []byte) []byte {
			return []byte(strings.Replace(string(b), `"offset_end":`, `"offset_end":1`, 1))
		},
		"no log file": func(_ *testing.T, b []byte) []byte {
			return []byte(strings.Replace(string(b), "2026-11-24", "2026-11-23", 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)
			mustAppend(t, l, clk, day(24), "test.a")

			path := filepath.Join(home, "state", headFile)

			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if b = edit(t, b); b == nil {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, b, 0o600)
			}

			if err != nil {
				t.Fatal(err)
			}

			var synced []string
			l.sync = func(f *os.File) error {
				synced = append(synced, filepath.Base(f.Name()))

				return f.Sync()
			}

			for _, file := range []string{"2026-11-23.jsonl", "2026-11-24.jsonl", "2026-11-25.jsonl"} {
				synced = nil
				want, wantSynced := preflushByName(l, file), slices.Clone(synced)

				s, err := l.stage(file)
				if err != nil {
					t.Fatal(err)
				}

				synced = nil
				got := l.preflush(file, &s)
				s.discard()

				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("%s: head (-want +got):\n%s", file, diff)
				}

				if diff := cmp.Diff(wantSynced, synced); diff != "" {
					t.Errorf("%s: files synced (-want +got):\n%s", file, diff)
				}
			}
		})
	}
}
