// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// Reject invalid caller payloads before even waiting for the append lock (§8.5 step 1).
func TestAppendPreparesBeforeLock(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"identity", "oversized", "date", "inexact-number"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			clk := &testClock{now: day(24)}
			waits := 0
			l := openLog(t, t.TempDir(), clk, func(c *Config) {
				c.Lock.Sleep = func(time.Duration) { waits++ }
			})
			lk, err := fslock.Acquire(t.Context(), l.path(eventsDir, lockFile), fslock.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lk.Release() }()
			rec := record(t, clk, day(24), "test.a")
			switch kind {
			case "identity":
				rec.DeviceID = "not-permitted"
			case "oversized":
				rec.Summary = strings.Repeat("x", maxLine)
			case "date":
				rec.TS = "invalid"
			case "inexact-number":
				n := int64(9007199254740993)
				rec.DurationMS = &n
			}
			err = l.Append(t.Context(), rec)
			if !errors.Is(err, ErrNotWritable) || errors.Is(err, fslock.ErrTimeout) || waits != 0 {
				t.Fatalf("invalid payload: err=%v, lock waits=%d; want rejection before lock", err, waits)
			}
		})
	}
}

func TestAppendPreparedRejectsHeadAndSize(t *testing.T) {
	t.Parallel()
	clk := &testClock{now: day(24)}
	rec := record(t, clk, day(24), "test.a")
	p, err := prepare(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []chain.Link{
		{Seq: -1, Hash: chain.GenesisHash},
		{Seq: 0, Hash: "sha256:" + strings.Repeat("1", 64)},
		{Seq: 1, Hash: "invalid"},
		{Seq: math.MaxInt64, Hash: chain.GenesisHash},
	} {
		if _, _, err := p.seal(link); !errors.Is(err, ErrNotWritable) {
			t.Fatalf("invalid head %v: %v", link, err)
		}
	}
	// Fill the stored line exactly, then grow seq by two digits under the lock.
	rec.Summary = "x"
	p, err = prepare(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Summary = strings.Repeat("x", maxLine-p.size)
	p, err = prepare(rec)
	if err != nil {
		t.Fatal(err)
	}
	line, _, err := p.seal(chain.GenesisLink())
	if err != nil || len(line)+1 != maxLine {
		t.Fatalf("boundary: bytes=%d err=%v", len(line)+1, err)
	}
	if _, _, err := p.seal(chain.Link{Seq: 99, Hash: chain.GenesisHash}); !errors.Is(err, ErrNotWritable) {
		t.Fatalf("sequence growth must reject oversized line: %v", err)
	}
}

// Prepared output must be identical to event.Seal, including its canonical number/string
// encoding, overwritten chain fields and exclusion of local from the hash.
func TestAppendPreparedMatchesSeal(t *testing.T) {
	t.Parallel()
	clk := &testClock{now: day(24)}
	for _, seq := range []int64{0, 9, 99, 9007199254740991, 9007199254740992, 9007199254740993, math.MaxInt64 - 1} {
		link := chain.Link{Seq: seq, Hash: chain.GenesisHash}
		for _, local := range []bool{false, true} {
			rec := record(t, clk, day(24), "test.a")
			rec.Seq, rec.PrevHash, rec.Hash = 123, "ignored", "ignored"
			rec.Summary = "<>&\u2028\u2029\n\"\\雪"
			n := int64(9007199254740992)
			rec.DurationMS = &n
			if local {
				rec.Local = &schema.EventLocal{Summary: "local-only", ArgsRedacted: `{"seq":1,"hash":"nested"}`}
			}
			p, err := prepare(rec)
			if err != nil {
				t.Fatal(err)
			}
			got, next, sealErr := p.seal(link)
			a, err := chain.NewAppender(chain.EventLog(), link)
			if err != nil {
				t.Fatal(err)
			}
			want, err := event.Seal(a, rec)
			if (err == nil) != (sealErr == nil) {
				t.Fatalf("seq=%d: prepared err=%v, event.Seal err=%v", seq, sealErr, err)
			}
			if err != nil {
				continue
			}
			if diff := cmp.Diff(string(want), string(got)); diff != "" {
				t.Fatalf("seq=%d local=%v (-want +got):\n%s", seq, local, diff)
			}
			if next != a.Head() {
				t.Fatalf("head=%v, want %v", next, a.Head())
			}
			if local {
				rec.Local.Summary = "changed local-only"
				other, err := prepare(rec)
				if err != nil {
					t.Fatal(err)
				}
				line, head, err := other.seal(link)
				if err != nil || head != next || bytes.Equal(line, got) {
					t.Fatalf("local changed hash or not output: head=%v err=%v", head, err)
				}
			}
		}
	}
}
