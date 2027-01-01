// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fslock

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

// TestWindowsLockProceduresShared checks that concurrent callers reuse the
// same lazy procedures, retaining their resolved addresses between lock calls.
func TestWindowsLockProceduresShared(t *testing.T) {
	const callers = 16
	var got [callers][2]*syscall.LazyProc
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			got[i][0], got[i][1] = windowsLockProcedures()
		})
	}
	wg.Wait()
	for _, pair := range got {
		if pair[0] == nil || pair[1] == nil || pair[0] == pair[1] {
			t.Fatal("expected distinct lock and unlock procedures")
		}
		if pair != got[0] {
			t.Fatal("concurrent callers did not share the lazy procedures")
		}
	}
}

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
