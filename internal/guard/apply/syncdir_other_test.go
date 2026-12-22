// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package apply

import (
	"path/filepath"
	"testing"
)

// TestSyncDirPOSIX: on macOS and Linux syncDir fsyncs the directory, and a directory that cannot be opened is
// an error, never a silent success.
func TestSyncDirPOSIX(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir: %v", err)
	}
	if err := syncDir(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("syncDir of a missing directory succeeded")
	}
}
