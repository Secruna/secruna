// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
)

func TestDedupWindowAndAnswer(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := dedupKey("claude-code", "call-1", "PreToolUse", "", "")
	want := dedupRecord{CreatedAt: now, Result: Result{Outcome: Deny, Resolution: ResolutionNone, Message: "blocked"}, RuleID: "default/other", EventID: "evt_00000000000000000000000001"}
	if err := saveDedup(t.Context(), home, key, want); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		age  time.Duration
		hit  bool
	}{
		{"new", 0, true}, {"inside", 10*time.Second - time.Nanosecond, true}, {"boundary", 10 * time.Second, false}, {"expired", time.Minute, false}, {"future", -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, hit, err := loadDedup(t.Context(), home, key, now.Add(tc.age))
			if err != nil || hit != tc.hit {
				t.Fatalf("hit=%v err=%v", hit, err)
			}
			if hit {
				if diff := cmp.Diff(want, got); diff != "" {
					t.Fatal(diff)
				}
			}
		})
	}
}

// TestDedupSaveWritesOutsideLogLock: the duplicate record is written and fsynced before the
// event-log lock is taken, and only renamed under it, so the shared lock is never held for an
// fsync (NFR-3.5). While another writer holds the lock, the complete temporary file must exist.
func TestDedupSaveWritesOutsideLogLock(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	key := dedupKey("claude-code", "call-1", "PreToolUse", "", "")
	rec := dedupRecord{CreatedAt: now, Result: Result{Outcome: Deny, Resolution: ResolutionNone, Message: "blocked"}, RuleID: "default/other", EventID: "evt_00000000000000000000000001"}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- saveDedup(t.Context(), home, key, rec) }()
	staged := false
	for !staged {
		select {
		case err := <-done:
			_ = lock.Release()
			t.Fatalf("saveDedup returned %v before writing its temporary file outside the held log lock", err)
		default:
		}
		entries, _ := os.ReadDir(filepath.Join(home, "state", "dedup"))
		for _, e := range entries {
			if info, err := e.Info(); err == nil && strings.HasPrefix(e.Name(), ".tmp-") && info.Size() == int64(len(raw)) {
				staged = true
			}
		}
		runtime.Gosched()
	}
	if _, err := os.Stat(filepath.Join(home, "state", "dedup", key)); !os.IsNotExist(err) {
		t.Errorf("the record was published while the log lock was held: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, hit, err := loadDedup(t.Context(), home, key, now); err != nil || !hit {
		t.Fatalf("hit=%v err=%v after the lock was released", hit, err)
	}
}

// Records and their lock files are removed after one hour; younger ones and
// anything that is not a regular file stay.
func TestDedupPrune(t *testing.T) {
	seed := func(t *testing.T, home string, now time.Time) {
		t.Helper()
		dir := filepath.Join(home, "state", "dedup")
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []struct {
			name string
			age  time.Duration
		}{{"old", time.Hour}, {"old.lock", 2 * time.Hour}, {"young", time.Hour - time.Second}, {"young.lock", time.Minute}} {
			path := filepath.Join(dir, f.name)
			if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, now.Add(-f.age), now.Add(-f.age)); err != nil {
				t.Fatal(err)
			}
		}
	}
	left := func(t *testing.T, home string) []string {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(home, "state", "dedup"))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	want := []string{"sub", "young", "young.lock"}
	t.Run("direct", func(t *testing.T) {
		now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
		home := t.TempDir()
		seed(t, home, now)
		pruneDedup(newWriteGate(t.Context()), home, now)
		if diff := cmp.Diff(want, left(t, home)); diff != "" {
			t.Fatal(diff)
		}
	})
	t.Run("maintenance", func(t *testing.T) {
		home, log, envelope, stamp := maintenanceFixture(t)
		seed(t, home, *stamp)
		maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, false)
		if diff := cmp.Diff(want, left(t, home)); diff != "" {
			t.Fatal(diff)
		}
	})
}

func TestDedupCursorKey(t *testing.T) {
	key := dedupKey("cursor", "", "beforeShellExecution", "generation-1", "git status")
	if len(key) != 32 {
		t.Fatalf("key length=%d", len(key))
	}
	for _, other := range []string{
		dedupKey("cursor", "", "beforeShellExecution", "generation-2", "git status"),
		dedupKey("cursor", "", "beforeShellExecution", "generation-1", "git push"),
		dedupKey("cursor", "", "beforeReadFile", "generation-1", "git status"),
	} {
		if other == key {
			t.Fatal("distinct call collides")
		}
	}
	if dedupKey("cursor", "", "beforeShellExecution", "", "git status") != "" {
		t.Fatal("missing identity must not deduplicate")
	}
}
