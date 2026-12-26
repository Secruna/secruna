// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
)

// TestRecoveryTornLine: a file cut in the middle of its last line is truncated after the last
// newline on the next append; a guard.error log.torn_tail record with bytes_discarded takes the
// lost record's seq and precedes the new record; the chain verifies (acceptance criterion 2).
func TestRecoveryTornLine(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	for _, code := range []string{"test.a", "test.b", "test.c"} {
		mustAppend(t, l, clk, day(24), code)
	}

	path := filepath.Join(home, "events", "2026-11-24.jsonl")

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lastStart := bytes.LastIndexByte(b[:len(b)-1], '\n') + 1
	cut := lastStart + (len(b)-lastStart)/2

	if err := os.Truncate(path, int64(cut)); err != nil {
		t.Fatal(err)
	}

	mustAppend(t, l, clk, day(24), "test.d")

	recs := lines(t, home, "2026-11-24.jsonl")
	if len(recs) != 4 {
		t.Fatalf("%d records after recovery, want 4", len(recs))
	}

	torn, next := recs[2], recs[3]
	if torn.Seq != 3 || torn.Type != string(event.TypeError) || torn.Error == nil || torn.Error.Code != "log.torn_tail" ||
		torn.Error.BytesDiscarded == nil || *torn.Error.BytesDiscarded != int64(cut-lastStart) {
		t.Errorf("record 3 = %+v (error %+v), want guard.error log.torn_tail with bytes_discarded %d",
			torn, torn.Error, cut-lastStart)
	}

	if next.Seq != 4 || next.Error == nil || next.Error.Code != "test.d" {
		t.Errorf("record 4 = seq %d error %+v, want the new record test.d", next.Seq, next.Error)
	}

	verifyIntact(t, home, 4)
}

// TestRecoveryModifiedLine: a last line that no longer verifies is adopted as the head anyway; a
// guard.tamper.detected record with state modified follows it; verification fails at its seq.
func TestRecoveryModifiedLine(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	for _, code := range []string{"test.a", "test.b", "test.c"} {
		mustAppend(t, l, clk, day(24), code)
	}

	path := filepath.Join(home, "events", "2026-11-24.jsonl")

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// One byte more, so that the size no longer matches offset_end.
	b = bytes.Replace(b, []byte(`"code":"test.c"`), []byte(`"code":"test.cc"`), 1)
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: a file of the test log in a temporary directory.
		t.Fatal(err)
	}

	mustAppend(t, l, clk, day(24), "test.d")

	recs := lines(t, home, "2026-11-24.jsonl")
	if len(recs) != 5 {
		t.Fatalf("%d records after recovery, want 5", len(recs))
	}

	tamper := recs[3]
	if tamper.Seq != 4 || tamper.PrevHash != recs[2].Hash || tamper.Type != string(event.TypeTamperDetected) ||
		tamper.Tamper == nil || len(tamper.Tamper.Findings) != 1 || tamper.Tamper.Findings[0].State != "modified" ||
		filepath.Base(tamper.Tamper.Findings[0].Path) != "2026-11-24.jsonl" {
		t.Errorf("record 4 = %+v (tamper %+v), want guard.tamper.detected modified on the log file", tamper, tamper.Tamper)
	}

	if recs[4].Seq != 5 || recs[4].Error == nil || recs[4].Error.Code != "test.d" {
		t.Errorf("record 5 = seq %d, want the new record", recs[4].Seq)
	}

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatal(err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 3 || rep.Failure.Reason != chain.ReasonHashMismatch {
		t.Errorf("Verify = %q, want hash_mismatch at seq 3", rep)
	}
}

// TestRecoveryHeadBehindLog: a head that is behind the log (a crash between the append and the
// head update) or absent is replaced by the last line, and the chain continues without a gap or
// an extra record.
func TestRecoveryHeadBehindLog(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"behind", "absent"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)
			headPath := filepath.Join(home, "state", "chain-head.json")

			mustAppend(t, l, clk, day(24), "test.a")

			old, err := os.ReadFile(headPath)
			if err != nil {
				t.Fatal(err)
			}

			mustAppend(t, l, clk, day(24), "test.b")

			if name == "behind" {
				err = os.WriteFile(headPath, old, 0o600) //nolint:gosec // G703: the head of the test log in a temporary directory.
			} else {
				err = os.Remove(headPath)
			}

			if err != nil {
				t.Fatal(err)
			}

			mustAppend(t, l, clk, day(24), "test.c")

			recs := lines(t, home, "2026-11-24.jsonl")
			if len(recs) != 3 || recs[2].Seq != 3 || recs[2].Error.Code != "test.c" {
				t.Fatalf("records = %+v, want 3 with the new one at seq 3", recs)
			}

			verifyIntact(t, home, 3)
		})
	}
}

// TestRecoveryHeadAheadOfLog: a head with a later seq than the log (complete records removed from
// the tail, a daily file or every file deleted) is not reset by the next append: the chain
// continues from the head after a guard.tamper.detected log_truncated record, so verification
// still fails at the first removed seq (SEC-30).
func TestRecoveryHeadAheadOfLog(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"last line", "newest file", "every file"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(25)}
			l := openLog(t, home, clk, nil)
			events := filepath.Join(home, "events")

			mustAppend(t, l, clk, day(24), "test.a")
			mustAppend(t, l, clk, day(24), "test.b")
			mustAppend(t, l, clk, day(25), "test.c")

			removed := int64(3)

			var err error

			switch name {
			case "last line": // a complete line, so nothing is torn
				err = os.Truncate(filepath.Join(events, "2026-11-25.jsonl"), 0)
			case "newest file":
				err = os.Remove(filepath.Join(events, "2026-11-25.jsonl"))
			default:
				removed = 1
				err = errors.Join(os.Remove(filepath.Join(events, "2026-11-24.jsonl")), os.Remove(filepath.Join(events, "2026-11-25.jsonl")))
			}

			if err != nil {
				t.Fatal(err)
			}

			mustAppend(t, l, clk, day(25), "test.d")

			recs := lines(t, home, "2026-11-25.jsonl")
			if len(recs) != 2 || recs[0].Seq != 4 || recs[0].Type != string(event.TypeTamperDetected) ||
				recs[0].Tamper == nil || len(recs[0].Tamper.Findings) != 1 || recs[0].Tamper.Findings[0].State != "log_truncated" ||
				recs[1].Seq != 5 || recs[1].Error == nil || recs[1].Error.Code != "test.d" {
				t.Fatalf("records of the newest file = %+v, want tamper log_truncated at seq 4, then test.d at seq 5", recs)
			}

			if h := readHead(t, home); h.Seq != 5 {
				t.Errorf("head seq %d, want 5", h.Seq)
			}

			rep, err := Verify(t.Context(), home)
			if err != nil {
				t.Fatal(err)
			}

			if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != removed || rep.Failure.Reason != chain.ReasonSeqGap {
				t.Errorf("Verify = %q, want seq_gap at seq %d", rep, removed)
			}
		})
	}
}

// TestRecoveryUnreadableHead: a head file that does not parse is recovered from the log too, and
// a log line that does not parse refuses the append (log_not_writable) instead of guessing.
func TestRecoveryUnreadableHead(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	if err := os.WriteFile(filepath.Join(home, "state", "chain-head.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	mustAppend(t, l, clk, day(24), "test.b")
	verifyIntact(t, home, 2)

	if err := os.WriteFile(filepath.Join(home, "events", "2026-11-24.jsonl"), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := l.Append(t.Context(), record(t, clk, day(24), "test.c")); !errors.Is(err, ErrNotWritable) {
		t.Errorf("Append after an unparsable last line: %v, want ErrNotWritable", err)
	}
}

// TestRecoveryRefusesWhatItCannotRepair: recovery repairs only a torn last line within the last
// 64 KiB of the newest daily file (§8.6). A longer last line, or a torn line in an older file, is
// not a crash of this log: the append is refused as log_not_writable and the file is left as it is.
func TestRecoveryRefusesWhatItCannotRepair(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", tailWindow+1)

	for _, tc := range []struct {
		name string
		tail string // added to the file of day 24
		next bool   // an empty file of day 25 follows
	}{
		{name: "torn line longer than the window", tail: long},
		{name: "complete line longer than the window", tail: long + "\n"},
		{name: "torn line in an older file", tail: `{"seq":2`, next: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(25)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")

			path := filepath.Join(home, "events", "2026-11-24.jsonl")

			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			before = append(before, tc.tail...)
			if err := os.WriteFile(path, before, 0o600); err != nil { //nolint:gosec // G703: a file of the test log in a temporary directory.
				t.Fatal(err)
			}

			if tc.next {
				if err := os.WriteFile(filepath.Join(home, "events", "2026-11-25.jsonl"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for range 2 { // the refusal repairs nothing, so it stays
				if err := l.Append(t.Context(), record(t, clk, day(25), "test.b")); !errors.Is(err, ErrNotWritable) {
					t.Fatalf("Append = %v, want ErrNotWritable", err)
				}
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if string(after) != string(before) {
				t.Errorf("the refused append changed the file from %d to %d bytes", len(before), len(after))
			}

			if rep, err := Verify(t.Context(), home); err == nil && rep.Intact() {
				t.Errorf("Verify = %q, want a failure", rep)
			}
		})
	}
}
