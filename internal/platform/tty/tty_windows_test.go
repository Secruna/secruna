// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"os"
	"path/filepath"
	"strings"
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
