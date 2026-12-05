// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestSyncProcessLockHeld starts secruna sync while another process holds state/sync.lock: it exits 0 at once,
// before reading the enrolment or contacting Control, and writes no sync state.
func TestSyncProcessLockHeld(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	home := filepath.Join(dir, "secruna-home")
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(home, "state", "sync.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	got := runBinary(t, bin, dir, "sync", "--home", home, "--reason", "manual")
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("second sync: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(home, "state", "sync.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the second sync wrote state: %v", err)
	}
	// Without the lock held the same home is not enrolled: the run does the work and refuses.
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if got := runBinary(t, bin, dir, "sync", "--home", home); got.code == 0 {
		t.Fatalf("sync of a home that is not enrolled: %+v", got)
	}
}
