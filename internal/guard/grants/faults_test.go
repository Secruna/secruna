// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package grants_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/grants"
)

// errLog is the failure of an event log.
var errLog = errors.New("event log not writable")

// failingLog refuses the events of type typ and records the others.
func failingLog(ev *events, typ string) grants.EventFunc {
	return func(ctx context.Context, got string, rec grants.Record) error {
		if got == typ {
			return errLog
		}
		return ev.log(ctx, got, rec)
	}
}

// TestIncompleteStoreRefuses: a store without a clock or a home refuses every operation with an
// error; it neither panics nor works in the current directory.
func TestIncompleteStoreRefuses(t *testing.T) {
	t.Parallel()
	rec := grants.Record{DecisionRef: "d_abc123", ActionFingerprint: "sha256:aa", RuleID: rule, CreatedAt: t0(), ExpiresAt: t0().Add(time.Minute)}
	for name, s := range map[string]grants.Store{
		"zero store": {},
		"no clock":   {Home: t.TempDir()},
		"no home":    {Now: t0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if did, err := s.CreatePending(t.Context(), rec); err == nil || did != "" {
				t.Errorf("CreatePending = %q, %v; want an error", did, err)
			}
			if _, err := s.Pending(t.Context(), "d_abc123"); err == nil || errors.Is(err, grants.ErrNoPending) {
				t.Errorf("Pending = %v, want an error about the store", err)
			}
			if err := s.Approve(t.Context(), rec); err == nil {
				t.Error("Approve succeeded")
			}
			if ok, err := s.Consume(t.Context(), "sha256:aa", rule, "evt_1"); err == nil || ok {
				t.Errorf("Consume = %v, %v; want an error", ok, err)
			}
			if err := s.Prune(t.Context()); err == nil {
				t.Error("Prune succeeded")
			}
		})
	}
}

// TestConsumeLogFailure: when the consumption cannot be recorded the action is not allowed, and
// the grant is spent, so a retry with a working log is not allowed either.
func TestConsumeLogFailure(t *testing.T) {
	t.Parallel()
	s, _, ev := newStore(t)
	approved(t, s, "sha256:aa")
	broken := s
	broken.Log = failingLog(ev, grants.EventConsumed)
	if ok, err := broken.Consume(t.Context(), "sha256:aa", rule, "evt_1"); ok || !errors.Is(err, errLog) {
		t.Fatalf("Consume with a failing log = %v, %v; want false and the log's error", ok, err)
	}
	if ok, err := s.Consume(t.Context(), "sha256:aa", rule, "evt_2"); ok || err != nil {
		t.Fatalf("Consume after the failure = %v, %v; want false, nil", ok, err)
	}
}

// TestPruneFailures: a failure is returned and does not keep the rest from being pruned.
func TestPruneFailures(t *testing.T) {
	t.Parallel()
	// expired leaves one expired grant and one expired pending decision in s.
	expired := func(t *testing.T, s grants.Store, c *clock) (grant, pending string) {
		t.Helper()
		approved(t, s, "sha256:aa")
		did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:bb", RuleID: rule})
		if err != nil {
			t.Fatal(err)
		}
		c.Add(grants.Validity)
		dir := filepath.Join(s.Home, "state", "grants")
		return filepath.Join(dir, "granted", grants.Key("sha256:aa", rule)+".json"), filepath.Join(dir, "pending", did+".json")
	}
	gone := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s not pruned: %v", filepath.Base(path), err)
		}
	}
	t.Run("directory not readable", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		grant, pending := expired(t, s, c)
		if err := os.RemoveAll(filepath.Dir(pending)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Dir(pending), nil, 0o600); err != nil { // a file in place of the directory
			t.Fatal(err)
		}
		if err := s.Prune(t.Context()); err == nil {
			t.Error("Prune = nil, want an error")
		}
		gone(t, grant)
	})
	t.Run("corrupt record", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		grant, pending := expired(t, s, c)
		if err := os.WriteFile(pending, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.Prune(t.Context()); err == nil {
			t.Error("Prune = nil, want an error")
		}
		gone(t, grant)
	})
	t.Run("event log", func(t *testing.T) {
		t.Parallel()
		s, c, ev := newStore(t)
		grant, pending := expired(t, s, c)
		s.Log = failingLog(ev, grants.EventExpired)
		if err := s.Prune(t.Context()); !errors.Is(err, errLog) {
			t.Errorf("Prune = %v, want the log's error", err)
		}
		gone(t, grant)
		gone(t, pending)
	})
	t.Run("consumed entry not removable", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		consumed := filepath.Join(s.Home, "state", "grants", "consumed")
		stuck, old := filepath.Join(consumed, "a.json"), filepath.Join(consumed, "b.json")
		if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o700); err != nil { // a directory that is not empty
			t.Fatal(err)
		}
		if err := os.WriteFile(old, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{stuck, old} {
			if err := os.Chtimes(path, t0(), t0()); err != nil {
				t.Fatal(err)
			}
		}
		c.Add(grants.Retention + time.Second)
		if err := s.Prune(t.Context()); err == nil {
			t.Error("Prune = nil, want an error")
		}
		gone(t, old)
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		s, c, ev := newStore(t)
		grant, _ := expired(t, s, c)
		before := ev.got()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := s.Prune(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Prune = %v, want context.Canceled", err)
		}
		if _, err := os.Stat(grant); err != nil || !slices.Equal(before, ev.got()) {
			t.Errorf("a cancelled Prune changed the store: %v, events %v", err, ev.got())
		}
	})
}

// TestPruneConsumedByRecordTime: the retention of a consumed grant counts from the approval its
// record names, not from the file's modification time, which a copy or a restore changes. A
// record without a usable time falls back to the modification time.
func TestPruneConsumedByRecordTime(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	now := t0().Add(30 * day)
	for name, c := range map[string]struct {
		approvedAt, createdAt, modified time.Time
		pruned                          bool
	}{
		"old approval, new file":         {approvedAt: now.Add(-8 * day), modified: now, pruned: true},
		"recent approval, old file":      {approvedAt: now.Add(-6 * day), modified: now.Add(-20 * day)},
		"old claim without an approval":  {createdAt: now.Add(-8 * day), modified: now, pruned: true},
		"no time, old file":              {modified: now.Add(-8 * day), pruned: true},
		"no time, new file":              {modified: now},
		"approval in the future, old":    {approvedAt: now.Add(day), modified: now.Add(-8 * day), pruned: true},
		"approval in the future, recent": {approvedAt: now.Add(day), modified: now.Add(-6 * day)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, clk, _ := newStore(t)
			clk.Add(30 * day)
			dir := filepath.Join(s.Home, "state", "grants", "consumed")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "k.evt_1.json")
			if err := os.WriteFile(path, marshal(t, grants.Record{ApprovedAt: c.approvedAt, CreatedAt: c.createdAt}), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, c.modified, c.modified); err != nil {
				t.Fatal(err)
			}
			if err := s.Prune(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) != c.pruned {
				t.Fatalf("Stat after Prune = %v, want pruned %t", err, c.pruned)
			}
		})
	}
}

// TestDirectoryModeCorrected: directories of the store that exist with a wider mode are set to
// 0700 by the next write.
func TestDirectoryModeCorrected(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		return // no permission bits
	}
	s, _, _ := newStore(t)
	root := filepath.Join(s.Home, "state", "grants")
	dirs := []string{root, filepath.Join(root, "pending"), filepath.Join(root, "granted"), filepath.Join(root, "consumed")}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	approved(t, s, "sha256:aa")
	for _, dir := range dirs {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v, %v; want 0700", filepath.Base(dir), info.Mode().Perm(), err)
		}
	}
}
