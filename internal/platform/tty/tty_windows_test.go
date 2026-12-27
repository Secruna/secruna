// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestToolhelpTreeReadsThisProcess (guard-runtime §16, §12.5): the Windows process tree
// (CreateToolhelp32Snapshot) names the executable of this test process and its parent.
func TestToolhelpTreeReadsThisProcess(t *testing.T) {
	args, parent, err := systemTree().Process(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Process(self): %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 1 || !strings.EqualFold(args[0], filepath.Base(exe)) {
		t.Errorf("args %q, want [%q]", args, filepath.Base(exe))
	}
	if parent != os.Getppid() {
		t.Errorf("parent %d, want %d", parent, os.Getppid())
	}
}

// TestToolhelpTreeRefusesUnknown: a process id that is not running, or not a process id, is an
// error, so that Check refuses (fail closed).
func TestToolhelpTreeRefusesUnknown(t *testing.T) {
	for _, pid := range []int{-1, 0, 0x7ffffff0} {
		if args, _, err := systemTree().Process(t.Context(), pid); err == nil {
			t.Errorf("Process(%d) = %q, want an error", pid, args)
		}
	}
}

// TestToolhelpTreeWalksToTheTop: the walk over the real ancestors of this process ends without
// an error, although the parent of the topmost one has exited.
func TestToolhelpTreeWalksToTheTop(t *testing.T) {
	pid := os.Getpid()
	for range MaxAncestors {
		args, parent, err := systemTree().Process(t.Context(), pid)
		if err != nil {
			t.Fatalf("Process(%d): %v", pid, err)
		}
		t.Logf("%d %q, parent %d", pid, args, parent)
		if parent <= 0 {
			return
		}
		pid = parent
	}
}

// TestControllingConsoleWrites: the controlling terminal accepts the prompt of Confirm. The
// input handle CONIN$ alone cannot be written to.
func TestControllingConsoleWrites(t *testing.T) {
	term, err := openControlling()
	if err != nil { // the test runner has no console: give this process one
		if r, _, errno := syscall.NewLazyDLL("kernel32.dll").NewProc("AllocConsole").Call(); r == 0 {
			t.Fatalf("no console: %v; AllocConsole: %v", err, errno)
		}
		if term, err = openControlling(); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = term.Close() }()
	if _, err := term.Write([]byte("console test\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
}
