// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fslock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestLockFileExExcludesOtherHandle (guard-runtime §16): LockFileEx on one handle makes a
// second handle of the same file report "held" (false, no error) instead of an error, and the
// second handle gets the lock once the first one is unlocked.
func TestLockFileExExcludesOtherHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	a, b := open(), open()

	if ok, err := tryLock(a); !ok || err != nil {
		t.Fatalf("first handle: %v, %v; want the lock", ok, err)
	}
	if ok, err := tryLock(b); ok || err != nil {
		t.Fatalf("second handle while held: %v, %v; want false without an error", ok, err)
	}
	if err := unlock(a); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if ok, err := tryLock(b); !ok || err != nil {
		t.Fatalf("second handle after unlock: %v, %v; want the lock", ok, err)
	}
	if err := unlock(b); err != nil {
		t.Fatalf("unlock: %v", err)
	}
}

// TestLockOnClosedHandleFails: a lock call on a closed handle is an error, never "held" or
// "acquired" (fail closed).
func TestLockOnClosedHandleFails(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "x.lock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if ok, err := tryLock(f); ok || err == nil {
		t.Fatalf("closed handle: %v, %v; want an error", ok, err)
	}
}

// TestReplaceWhileLocked: the atomic replace of the design (MoveFileEx with
// MOVEFILE_REPLACE_EXISTING, which os.Rename calls on Windows) replaces an existing state file
// while the lock file beside it is held.
func TestReplaceWhileLocked(t *testing.T) {
	dir := t.TempDir()
	l, err := Acquire(t.Context(), filepath.Join(dir, ".lock"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release() }()
	target, tmp := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.json.tmp")
	for name, data := range map[string]string{target: "old", tmp: "new"} {
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatalf("replace: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new" {
		t.Fatalf("after replace: %q, %v", got, err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left: %v", err)
	}
}
