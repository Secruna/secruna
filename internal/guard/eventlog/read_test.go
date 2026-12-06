// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestReadAfterCursor reads the upload candidates: the records after a sequence number, in
// order across daily files, with their chain members and stored bytes (the log is the queue).
func TestReadAfterCursor(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(20)}
	l := openLog(t, home, clk, nil)

	for d := 20; d <= 22; d++ {
		mustAppend(t, l, clk, day(d), "a")
		mustAppend(t, l, clk, day(d).Add(1), "b")
	}

	all, err := Read(t.Context(), home, 0, day(1))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if len(all) != 6 {
		t.Fatalf("Read(0) = %d records, want 6", len(all))
	}

	var seqs []int64

	for i, r := range all {
		seqs = append(seqs, r.Seq)

		if i > 0 && r.PrevHash != all[i-1].Hash {
			t.Errorf("seq %d prev_hash %s, want %s", r.Seq, r.PrevHash, all[i-1].Hash)
		}

		if r.Size != int64(len(r.Line))+1 || r.TS.IsZero() {
			t.Errorf("seq %d: size %d for a line of %d, ts %v", r.Seq, r.Size, len(r.Line), r.TS)
		}
	}

	if diff := cmp.Diff([]int64{1, 2, 3, 4, 5, 6}, seqs); diff != "" {
		t.Errorf("seqs (-want +got):\n%s", diff)
	}

	after, err := Read(t.Context(), home, 3, day(1))
	if err != nil || len(after) != 3 || after[0].Seq != 4 {
		t.Fatalf("Read(3) = %d records from %v, %v; want 3 from seq 4", len(after), first(after), err)
	}

	// since skips daily files of earlier dates.
	recent, err := Read(t.Context(), home, 0, day(22))
	if err != nil || len(recent) != 2 || recent[0].Seq != 5 {
		t.Fatalf("Read(since day 22) = %d records from %v, %v; want 2 from seq 5", len(recent), first(recent), err)
	}
}

// TestReadRefusesUnparsableLine fails closed: a line that is not a record ends the read with an
// error instead of being skipped, and a torn last line (no newline) is not a candidate.
func TestReadRefusesUnparsableLine(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(20)}
	l := openLog(t, home, clk, nil)
	mustAppend(t, l, clk, day(20), "a")

	file := filepath.Join(home, "events", "2026-11-20.jsonl")

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.WriteString(`{"seq":2,"ts":"2026-11-20T12:00:00.000Z"`); err != nil {
		t.Fatal(err)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := Read(t.Context(), home, 0, day(1))
	if err != nil || len(got) != 1 {
		t.Fatalf("torn tail: Read = %d records, %v; want 1 and no error", len(got), err)
	}

	if err := os.WriteFile(file, []byte("not a record\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got, err := Read(t.Context(), home, 0, day(1)); err == nil {
		t.Fatalf("Read of an unparsable line = %d records and no error", len(got))
	}
}

func first(rs []Stored) any {
	if len(rs) == 0 {
		return nil
	}

	return rs[0].Seq
}
