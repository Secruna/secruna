// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// corpus returns the example records of every event type and one record per text that JSON escapes
// or that names a chain member.
func corpus(t testing.TB) []event.Record {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "examples", "guard", "events-2026-11-22.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	var out []event.Record

	for line := range bytes.Lines(b) {
		if !json.Valid(line) {
			continue // the example file has one record with a quote left unescaped
		}

		var rec event.Record
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatal(err)
		}

		rec.DeviceID, rec.UserID = "", "" // the device writes neither
		out = append(out, rec)
	}

	if len(out) != 12 {
		t.Fatalf("%d valid example records, want 12", len(out))
	}

	clk := &testClock{now: day(24)}
	for _, text := range []string{"", "\x00\x1f\x7f", "<>&  ", `"seq":1,"prev_hash":"x"`, "雪 \U0001F600", strings.Repeat("y", 4<<10)} {
		rec := record(t, clk, day(24), "test.a")
		rec.Summary = text
		out = append(out, rec)
		rec.Local = &schema.EventLocal{Summary: text, ArgsRedacted: text}
		out = append(out, rec)
	}

	return out
}

// TestSealMatchesEventSeal: a prepared record sealed under the lock is byte for byte the line of
// event.Seal, with the same link, for every record of the corpus and every length of the sequence.
func TestSealMatchesEventSeal(t *testing.T) {
	t.Parallel()

	for i, rec := range corpus(t) {
		p, err := prepare(rec)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}

		for _, seq := range []int64{0, 8, 9, 99999, 1<<53 - 2, 1<<53 - 1} {
			link := chain.Link{Seq: seq, Hash: chain.GenesisHash}
			if seq > 0 {
				link.Hash = "sha256:" + strings.Repeat("a7", 32)
			}

			a, err := chain.NewAppender(chain.EventLog(), link)
			if err != nil {
				t.Fatal(err)
			}

			want, err := event.Seal(a, rec)
			if err != nil {
				t.Fatal(err)
			}

			got, next, err := p.seal(link)
			if err != nil {
				t.Fatalf("record %d seq %d: %v", i, seq, err)
			}

			if diff := cmp.Diff(string(want), string(got)); diff != "" || next != a.Head() {
				t.Fatalf("record %d seq %d: link %v, want %v (-want +got):\n%s", i, seq, next, a.Head(), diff)
			}
		}
	}
}

// TestSealReadsNoBody: seal, which runs under the lock, neither encodes the record nor hashes what
// precedes prev_hash in the line. Both are destroyed after prepare, and the hash is still right.
func TestSealReadsNoBody(t *testing.T) {
	t.Parallel()

	for i, rec := range corpus(t) {
		p, err := prepare(rec)
		if err != nil {
			t.Fatal(err)
		}

		a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
		if err != nil {
			t.Fatal(err)
		}

		want, err := event.Seal(a, rec)
		if err != nil {
			t.Fatal(err)
		}

		p.rec = event.Record{}
		for j := range p.prevAt {
			p.line[j] = '#'
		}

		line, next, err := p.seal(chain.GenesisLink())
		if err != nil || next != a.Head() {
			t.Fatalf("record %d: link %v (%v), want %v: seal read the body again", i, next, err, a.Head())
		}

		if !bytes.Equal(line[p.prevAt:], want[p.prevAt:]) {
			t.Fatalf("record %d: the line from prev_hash on is %q, want %q", i, line[p.prevAt:], want[p.prevAt:])
		}
	}
}

// TestSealAllocations bounds the work of seal without a clock: the number of allocations is small
// and does not depend on the size of the record.
func TestSealAllocations(t *testing.T) {
	const limit = 8

	for _, size := range []int{1, 12 << 10} {
		rec := record(t, &testClock{now: day(24)}, day(24), "test.a")
		rec.Summary = strings.Repeat("x", size)

		p, err := prepare(rec)
		if err != nil {
			t.Fatal(err)
		}

		if n := testing.AllocsPerRun(100, func() {
			if _, _, err := p.seal(chain.GenesisLink()); err != nil {
				t.Fatal(err)
			}
		}); n > limit {
			t.Errorf("a summary of %d bytes: %v allocations, want at most %d", size, n, limit)
		}
	}
}

// TestAppendPreparesOutsideLock: Append encodes and hashes the record before it takes the lock, also
// the first record of a daily file, which carries two more members, and also when another writer
// moves the head while Append waits (NFR-3.5).
func TestAppendPreparesOutsideLock(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	other := openLog(t, home, clk, nil)
	l := openLog(t, home, clk, nil)

	var underLock []bool

	l.prepare = func(rec event.Record) (prepared, error) {
		underLock = append(underLock, lockHeld(t, home))

		return prepare(rec)
	}

	for _, d := range []int{24, 24, 25, 25} {
		underLock = nil

		mustAppend(t, l, clk, day(d), "test.a")
		mustAppend(t, other, clk, day(d), "test.b")

		if len(underLock) == 0 || slices.Contains(underLock, true) {
			t.Errorf("day %d: records prepared under the lock: %v, want at least one and none under it", d, underLock)
		}
	}

	for _, file := range []string{"2026-11-24.jsonl", "2026-11-25.jsonl"} {
		for i, rec := range lines(t, home, file) {
			if (rec.ChainID == testChainID) != (i == 0) || (rec.OS == "linux") != (i == 0) {
				t.Errorf("%s record %d: chain_id %q, os %q; want them on the first record only", file, i+1, rec.ChainID, rec.OS)
			}
		}
	}

	verifyIntact(t, home, 8)
}

// BenchmarkAppendUnderLock reports the lock hold time of an append to a warm log without contention:
// the mean as hold-ns/op and the 99th percentile as hold-p99-ns.
func BenchmarkAppendUnderLock(b *testing.B) {
	for _, size := range []int{100, 8 << 10} {
		b.Run(fmt.Sprintf("summary=%d", size), func(b *testing.B) {
			clk := &testClock{now: day(24)}

			l, err := Open(Config{Home: b.TempDir(), ChainID: testChainID, OS: "linux", Version: "0.1.0-test", Now: clk.Now, NewID: clk.NewID})
			if err != nil {
				b.Fatal(err)
			}

			l.recordHolds = true
			rec := record(b, clk, day(24), "test.a")
			rec.Summary = strings.Repeat("x", size)

			for b.Loop() {
				if err := l.Append(b.Context(), rec); err != nil {
					b.Fatal(err)
				}
			}

			holds := l.Holds()
			slices.Sort(holds)

			var sum time.Duration
			for _, d := range holds {
				sum += d
			}

			b.ReportMetric(float64(sum)/float64(len(holds)), "hold-ns/op")
			b.ReportMetric(float64(holds[len(holds)*99/100]), "hold-p99-ns")
		})
	}
}

// BenchmarkSeal measures the work on the record under the lock.
func BenchmarkSeal(b *testing.B) {
	rec := record(b, &testClock{now: day(24)}, day(24), "test.a")
	rec.Summary = strings.Repeat("x", 1<<10)

	p, err := prepare(rec)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		if _, _, err := p.seal(chain.GenesisLink()); err != nil {
			b.Fatal(err)
		}
	}
}
