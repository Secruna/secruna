// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var errInjected = errors.New("injected fault")

// refuseHead makes the head file impossible to open for writing, so that Append replaces it by a
// rename instead of overwriting it.
func refuseHead(l *Log) {
	open := l.open
	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if strings.HasSuffix(name, headFile) {
			return nil, errInjected
		}

		return open(name, flag, perm)
	}
}

// TestAppendFaults: a failure before the record's line is written is log_not_writable and leaves
// the log as it was; a failure after it (stat, head write, strict fsync) is ErrNotDurable, not
// log_not_writable, because the record is in the log and appending it again would duplicate it.
// In every case the next append repairs the head and the chain verifies (SEC-30, S3).
func TestAppendFaults(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		inject  func(l *Log)
		written bool // the record of the failing append is in the log
	}{
		{name: "open the daily file", inject: func(l *Log) {
			open := l.open
			l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if strings.HasSuffix(name, fileSuffix) {
					return nil, errInjected
				}

				return open(name, flag, perm)
			}
		}},
		{name: "write the line", inject: func(l *Log) {
			open := l.open
			l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if strings.HasSuffix(name, fileSuffix) {
					return os.Open(name) // read-only, so that the write fails
				}

				return open(name, flag, perm)
			}
		}},
		{name: "create the head's temporary file", inject: func(l *Log) {
			refuseHead(l)
			open := l.open
			l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if strings.HasSuffix(name, ".tmp") {
					return nil, errInjected
				}

				return open(name, flag, perm)
			}
		}},
		{name: "stat the written file", written: true, inject: func(l *Log) {
			l.stat = func(*os.File) (os.FileInfo, error) { return nil, errInjected }
		}},
		{name: "overwrite the head", written: true, inject: func(l *Log) {
			open := l.open
			l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if strings.HasSuffix(name, headFile) {
					return os.Open(name) // read-only, so that the write fails
				}

				return open(name, flag, perm)
			}
		}},
		{name: "rename the head", written: true, inject: func(l *Log) {
			refuseHead(l)
			l.rename = func(string, string) error { return errInjected }
		}},
		{name: "strict fsync", written: true, inject: func(l *Log) {
			l.cfg.Strict = true
			l.sync = func(*os.File) error { return errInjected }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")

			faulty := openLog(t, home, clk, nil)
			tc.inject(faulty)

			err := faulty.Append(t.Context(), record(t, clk, day(24), "test.b"))
			if err == nil {
				t.Fatal("Append with a fault succeeded")
			}

			if tc.written {
				if !errors.Is(err, ErrNotDurable) || errors.Is(err, ErrNotWritable) {
					t.Errorf("Append = %v, want ErrNotDurable and not ErrNotWritable", err)
				}
			} else if !errors.Is(err, ErrNotWritable) || errors.Is(err, ErrNotDurable) {
				t.Errorf("Append = %v, want ErrNotWritable", err)
			}

			want := 1
			if tc.written {
				want = 2
			}

			if got := len(lines(t, home, "2026-11-24.jsonl")); got != want {
				t.Errorf("%d records after the fault, want %d", got, want)
			}

			mustAppend(t, l, clk, day(24), "test.c")
			verifyIntact(t, home, want+1)
		})
	}
}

// TestAppendDayChangeSyncFails: when the previous daily file cannot be fsynced at a day change, the
// append is log_not_writable and opens no new daily file; the next append continues the chain.
func TestAppendDayChangeSyncFails(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	faulty := openLog(t, home, clk, nil)
	faulty.sync = func(*os.File) error { return errInjected }

	err := faulty.Append(t.Context(), record(t, clk, day(25), "test.b"))
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, errInjected) || errors.Is(err, ErrNotDurable) {
		t.Errorf("Append = %v, want ErrNotWritable with the injected fault", err)
	}

	if got, want := eventFiles(t, home), []string{"2026-11-24.jsonl"}; !slices.Equal(got, want) {
		t.Errorf("files %v, want %v", got, want)
	}

	verifyIntact(t, home, 1)
	mustAppend(t, l, clk, day(25), "test.c")
	verifyIntact(t, home, 2)
}

// TestAppendWriteCutShort: a write that fails after a part of the line reached the file (a full disk)
// is log_not_writable; the next append discards the part, records log.torn_tail and the chain
// verifies.
func TestAppendWriteCutShort(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	whole := readHead(t, home).OffsetEnd

	// The split write of the benchlock instrumentation, with the file closed between the halves.
	faulty := openLog(t, home, clk, func(c *Config) { c.TearPause = time.Millisecond })
	faulty.recordHolds = true

	var daily *os.File

	open := faulty.open
	faulty.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		f, err := open(name, flag, perm)
		if strings.HasSuffix(name, fileSuffix) {
			daily = f
		}

		return f, err
	}
	faulty.sleep = func(time.Duration) { _ = daily.Close() }

	err := faulty.Append(t.Context(), record(t, clk, day(24), "test.b"))
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, os.ErrClosed) || errors.Is(err, ErrNotDurable) {
		t.Errorf("Append = %v, want ErrNotWritable with the write error", err)
	}

	info, err := os.Stat(filepath.Join(home, "events", "2026-11-24.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	if info.Size() <= whole {
		t.Fatalf("the file has %d bytes, want a part of a line after %d", info.Size(), whole)
	}

	mustAppend(t, l, clk, day(24), "test.c")
	wantCodes(t, home, "test.a", "log.torn_tail", "test.c")

	if torn := lines(t, home, "2026-11-24.jsonl")[1].Error; torn.BytesDiscarded == nil || *torn.BytesDiscarded != info.Size()-whole {
		t.Errorf("log.torn_tail = %+v, want %d bytes discarded", torn, info.Size()-whole)
	}

	verifyIntact(t, home, 3)
}

// TestAppendRecoveryRecordFails: a failure after the recovery record is written, but before the
// caller's, is log_not_writable: the caller's record is not in the log. The next append continues
// after the recovery record.
func TestAppendRecoveryRecordFails(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	f, err := os.OpenFile(filepath.Join(home, "events", "2026-11-24.jsonl"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.WriteString(`{"seq":2,`)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}

	faulty := openLog(t, home, clk, nil)
	faulty.stat = func(*os.File) (os.FileInfo, error) { return nil, errInjected }

	err = faulty.Append(t.Context(), record(t, clk, day(24), "test.b"))
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, errInjected) || errors.Is(err, ErrNotDurable) {
		t.Errorf("Append = %v, want ErrNotWritable with the injected fault", err)
	}

	wantCodes(t, home, "test.a", "log.torn_tail")

	mustAppend(t, l, clk, day(24), "test.c")
	wantCodes(t, home, "test.a", "log.torn_tail", "test.c")
	verifyIntact(t, home, 3)
}

// wantCodes compares the error codes of the records of 2026-11-24, in file order.
func wantCodes(t *testing.T, home string, want ...string) {
	t.Helper()

	var got []string

	for _, r := range lines(t, home, "2026-11-24.jsonl") {
		if r.Error == nil {
			t.Fatalf("record %d is not a guard.error record", r.Seq)
		}

		got = append(got, r.Error.Code)
	}

	if !slices.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
}
