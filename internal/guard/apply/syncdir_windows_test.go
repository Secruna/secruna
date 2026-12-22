// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package apply

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSyncDirWindows: Windows refuses FlushFileBuffers on a directory handle opened read-only ("Access is
// denied"), so syncDir is a no-op there and an atomic write under a restricted home succeeds.
func TestSyncDirWindows(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir: %v", err)
	}
	path := filepath.Join(dir, "applied.json")
	if err := atomicWrite(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("atomicWrite: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "{}\n" {
		t.Fatalf("read back %q, %v", got, err)
	}
}
