// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"errors"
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

// TestRetentionWritesAnchorBeforeDeleting: when the anchor cannot be written, no file is deleted,
// so a crash or a failure never leaves deleted files without an anchor (§8.7 step 3).
func TestRetentionWritesAnchorBeforeDeleting(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	appendDays(t, l, clk)

	open := l.open
	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if filepath.Base(name) == "chain-anchor.json.tmp" {
			return nil, errInjected
		}

		return open(name, flag, perm)
	}

	deleted, err := l.Prune(t.Context())
	if !errors.Is(err, ErrNotWritable) || len(deleted) != 0 {
		t.Errorf("Prune without an anchor = %v, %v; want ErrNotWritable and nothing deleted", deleted, err)
	}

	if got := eventFiles(t, home); len(got) != 4 {
		t.Errorf("files left %v, want all four", got)
	}

	verifyIntact(t, home, 6)
}

// TestRetentionRefusesTamperedFile: a modified record in a file due for deletion is not pruned
// away: Prune verifies the files it deletes, deletes nothing and writes no anchor (SEC-30).
func TestRetentionRefusesTamperedFile(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	appendDays(t, l, clk)

	path := filepath.Join(home, "events", "2026-11-20.jsonl")

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, bytes.Replace(b, []byte("test.a"), []byte("test.x"), 1), 0o600); err != nil { //nolint:gosec // G703: a daily file of the test log in a temporary directory.
		t.Fatal(err)
	}

	deleted, err := l.Prune(t.Context())
	if err == nil || len(deleted) != 0 {
		t.Errorf("Prune of a modified file = %v, %v; want an error and nothing deleted", deleted, err)
	}

	if got := eventFiles(t, home); len(got) != 4 {
		t.Errorf("files left %v, want all four", got)
	}

	if _, err := os.Stat(filepath.Join(home, "state", "chain-anchor.json")); !os.IsNotExist(err) {
		t.Errorf("anchor written for a modified file: %v", err)
	}
}

// TestRetentionInterrupted: a crash after the anchor is written and before every file is deleted
// (§8.7 step 3) leaves files that the anchor already covers. Verification starts after them, an
// append continues the chain, and the next Prune deletes them without moving the anchor back.
func TestRetentionInterrupted(t *testing.T) {
	t.Parallel()

	for name, left := range map[string][]string{
		"no file deleted":  {"2026-11-20.jsonl", "2026-11-22.jsonl"},
		"one file deleted": {"2026-11-22.jsonl"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

			appendDays(t, l, clk)

			content := map[string][]byte{}

			for _, f := range left {
				b, err := os.ReadFile(filepath.Join(home, eventsDir, f))
				if err != nil {
					t.Fatal(err)
				}

				content[f] = b
			}

			if _, err := l.Prune(t.Context()); err != nil {
				t.Fatalf("Prune: %v", err)
			}

			for f, b := range content { // as if the deletion had not happened
				if err := os.WriteFile(filepath.Join(home, eventsDir, f), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			verifyIntact(t, home, 2)
			mustAppend(t, l, clk, day(25), "test.b")
			verifyIntact(t, home, 3)

			clk.set(day(25)) // the file of the 23rd is due too

			deleted, err := l.Prune(t.Context())
			if want := append(slices.Clone(left), "2026-11-23.jsonl"); err != nil || !slices.Equal(deleted, want) {
				t.Errorf("Prune after the crash = %v, %v; want %v", deleted, err, want)
			}

			if rep := verifyIntact(t, home, 2); rep.Head.Seq != 7 {
				t.Errorf("verified head seq %d, want 7", rep.Head.Seq)
			}
		})
	}
}

// TestRetentionAnchorHidesNothing: an anchor that names a later file than the last record it
// stands for does not hide records: verification fails at the first one it skips.
func TestRetentionAnchorHidesNothing(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	appendDays(t, l, clk)

	if _, err := l.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(home, stateDir, anchorFile)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, bytes.Replace(b, []byte("2026-11-22"), []byte("2026-11-23"), 1), 0o600); err != nil { //nolint:gosec // G703: the anchor of the test log in a temporary directory.
		t.Fatal(err)
	}

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatal(err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 5 || rep.Failure.Reason != chain.ReasonSeqGap {
		t.Errorf("Verify = %q, want seq_gap at seq 5", rep)
	}
}
