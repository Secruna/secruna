// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
)

// appendDays writes records on 2026-11-20 (two), -22 (two), -23 (one) and -24 (one).
func appendDays(t *testing.T, l *Log, clk *testClock) {
	t.Helper()

	for _, d := range []int{20, 20, 22, 22, 23, 24} {
		mustAppend(t, l, clk, day(d), "test.a")
	}
}

func eventFiles(t *testing.T, home string) []string {
	t.Helper()

	m, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	for i := range m {
		m[i] = filepath.Base(m[i])
	}

	slices.Sort(m)

	return m
}

// TestRetentionDeletesOldFilesAndAnchors: with retention 1 day on 2026-11-24 the files of the
// 20th and the 22nd are deleted, chain-anchor.json names the last pruned record, verification
// starts from it, and without it verification fails (acceptance criterion 4).
func TestRetentionDeletesOldFilesAndAnchors(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	appendDays(t, l, clk)
	lastPruned := lines(t, home, "2026-11-22.jsonl")[1]

	deleted, err := l.Prune(t.Context())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}

	if want := []string{"2026-11-20.jsonl", "2026-11-22.jsonl"}; !slices.Equal(deleted, want) {
		t.Errorf("deleted %v, want %v", deleted, want)
	}

	if got, want := eventFiles(t, home), []string{"2026-11-23.jsonl", "2026-11-24.jsonl"}; !slices.Equal(got, want) {
		t.Errorf("files left %v, want %v", got, want)
	}

	b, err := os.ReadFile(filepath.Join(home, "state", "chain-anchor.json"))
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}

	var anchor struct {
		ChainID           string `json:"chain_id"`
		Seq               int64  `json:"seq"`
		Hash              string `json:"hash"`
		PrunedThroughFile string `json:"pruned_through_file"`
	}
	if err := json.Unmarshal(b, &anchor); err != nil {
		t.Fatal(err)
	}

	if anchor.ChainID != testChainID || anchor.Seq != 4 || anchor.Hash != lastPruned.Hash ||
		anchor.PrunedThroughFile != "2026-11-22.jsonl" {
		t.Errorf("anchor = %+v, want seq 4, the hash of the last pruned record, file 2026-11-22.jsonl", anchor)
	}

	rep := verifyIntact(t, home, 2)
	if rep.Head.Seq != 6 {
		t.Errorf("verified head seq %d, want 6", rep.Head.Seq)
	}

	mustAppend(t, l, clk, day(24), "test.b")
	verifyIntact(t, home, 3)

	if err := os.Remove(filepath.Join(home, "state", "chain-anchor.json")); err != nil {
		t.Fatal(err)
	}

	rep, err = Verify(t.Context(), home)
	if err != nil {
		t.Fatal(err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 1 || rep.Failure.Reason != chain.ReasonSeqGap {
		t.Errorf("Verify without the anchor = %q, want seq_gap at seq 1", rep)
	}
}

// TestRetentionDefaultKeepsRecentFiles: with the default 30 days nothing of the last week is
// deleted and no anchor is written; the newest file is never deleted, however old.
func TestRetentionDefaultKeepsRecentFiles(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	appendDays(t, l, clk)

	deleted, err := l.Prune(t.Context())
	if err != nil || len(deleted) != 0 {
		t.Errorf("Prune = %v, %v; want nothing deleted", deleted, err)
	}

	if _, err := os.Stat(filepath.Join(home, "state", "chain-anchor.json")); !os.IsNotExist(err) {
		t.Errorf("anchor written without a deletion: %v", err)
	}

	clk.set(day(24).AddDate(1, 0, 0))

	deleted, err = l.Prune(t.Context())
	if err != nil || len(deleted) != 3 || slices.Contains(deleted, "2026-11-24.jsonl") {
		t.Errorf("Prune a year later = %v, %v; want every file but the newest", deleted, err)
	}

	verifyIntact(t, home, 1)
}
