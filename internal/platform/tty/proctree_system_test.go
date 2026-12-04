// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package tty

import (
	"os"
	"testing"
)

// TestSystemTreeReadsThisProcess reads this test process from the real process tree: the
// production tree must answer for a process of the same user, or Check refuses every person.
func TestSystemTreeReadsThisProcess(t *testing.T) {
	t.Parallel()

	args, parent, err := systemTree().Process(t.Context(), os.Getpid())
	if err != nil || len(args) == 0 || args[0] == "" {
		t.Fatalf("Process(self) = %q, %d, %v", args, parent, err)
	}
	if parent != os.Getppid() {
		t.Fatalf("parent = %d, want %d", parent, os.Getppid())
	}
}
