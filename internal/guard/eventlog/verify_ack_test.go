// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
)

// writeSync writes state/sync.json of home.
func writeSync(t *testing.T, home, body string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(home, "state", "sync.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyAcknowledged (§8.8 step 4): the log must hold what Control acknowledged. A log that
// ends before the acknowledged seq is truncated even when the head file was rolled back with it,
// and the record at the acknowledged seq must carry the acknowledged hash.
func TestVerifyAcknowledged(t *testing.T) {
	t.Parallel()

	other := "sha256:" + strings.Repeat("0", 64)

	for _, tc := range []struct {
		name   string
		seq    int64
		hash   func(second string) string
		fail   int64 // the failing seq, 0 when the chain is intact
		reason chain.Reason
		text   string
	}{
		{name: "never acknowledged"},
		{name: "inside the log", seq: 2, hash: func(second string) string { return second }},
		{name: "no hash", seq: 2},
		{name: "another hash", seq: 2, hash: func(string) string { return other }, fail: 2, reason: chain.ReasonHashMismatch},
		{name: "beyond the log", seq: 7, hash: func(string) string { return other }, fail: 4, reason: ReasonTailTruncated, text: "(Control holds seq 7)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			for _, code := range []string{"test.a", "test.b", "test.c"} {
				mustAppend(t, l, clk, day(24), code)
			}

			hash := ""
			if tc.hash != nil {
				hash = tc.hash(lines(t, home, "2026-11-24.jsonl")[1].Hash)
			}

			writeSync(t, home, fmt.Sprintf(`{"last_sync_at":"2026-11-24T12:00:00Z","acknowledged_through_seq":%d,"acknowledged_through_hash":%q}`, tc.seq, hash))

			if tc.fail == 0 {
				verifyIntact(t, home, 3)

				return
			}

			rep, err := Verify(t.Context(), home)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}

			if rep.Intact() || rep.ExitCode() != 1 || rep.Failure == nil || rep.Failure.Seq != tc.fail ||
				rep.Failure.Reason != tc.reason || !strings.Contains(rep.String(), tc.text) {
				t.Errorf("Verify = %q, want %s at seq %d with %q", rep, tc.reason, tc.fail, tc.text)
			}
		})
	}
}

// TestVerifyAcknowledgedAtAnchor: when retention deleted the acknowledged record itself, the anchor
// carries its hash; an acknowledgement before the anchor can no longer be compared.
func TestVerifyAcknowledgedAtAnchor(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(20)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	mustAppend(t, l, clk, day(20), "test.a")
	mustAppend(t, l, clk, day(20), "test.b")
	mustAppend(t, l, clk, day(24), "test.c")

	first := lines(t, home, "2026-11-20.jsonl")
	clk.set(day(24))

	if _, err := l.Prune(t.Context()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	ack := `{"acknowledged_through_seq":%d,"acknowledged_through_hash":%q}`

	writeSync(t, home, fmt.Sprintf(ack, 2, first[1].Hash))
	verifyIntact(t, home, 1)

	writeSync(t, home, fmt.Sprintf(ack, 1, first[0].Hash))
	verifyIntact(t, home, 1)

	writeSync(t, home, fmt.Sprintf(ack, 2, first[0].Hash))

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 2 || rep.Failure.Reason != chain.ReasonHashMismatch {
		t.Errorf("Verify = %q, want hash_mismatch at the anchor's seq 2", rep)
	}
}

// TestVerifySyncStateUnreadable: a sync state that does not parse, is over its size limit or names
// a negative seq is an error, never "nothing acknowledged" (fail closed).
func TestVerifySyncStateUnreadable(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"not json":     "{",
		"negative seq": `{"acknowledged_through_seq":-1}`,
		"wrong type":   `{"acknowledged_through_seq":"2"}`,
		"too long":     `{"x":"` + strings.Repeat("x", maxSyncState) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")
			writeSync(t, home, body)

			if rep, err := Verify(t.Context(), home); err == nil || rep.Intact() {
				t.Errorf("Verify = %q, %v; want an error and a report that is not intact", rep, err)
			}
		})
	}
}
