// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package permtest

import (
	"syscall"
	"testing"
)

// Fifo creates a named pipe at path. Nothing writes to it, so a plain open
// for reading blocks.
func Fifo(t testing.TB, path string) {
	t.Helper()

	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("permtest: mkfifo: %v", err)
	}
}
