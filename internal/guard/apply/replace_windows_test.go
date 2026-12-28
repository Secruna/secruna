// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package apply

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestAtomicWriteReplacesWhileLocked (guard-runtime §16): the replace that apply writes client
// files with (atomicWrite: temporary file, then MoveFileEx with MOVEFILE_REPLACE_EXISTING)
// replaces an existing file on Windows while apply.lock is held, and leaves no temporary file.
func TestAtomicWriteReplacesWhileLocked(t *testing.T) {
	state, dir := t.TempDir(), t.TempDir()
	lock, err := fslock.Acquire(t.Context(), filepath.Join(state, "apply.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	target := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(target, []byte(`{"old":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{`{"new":1}`, `{"new":2}`} {
		if err := atomicWrite(target, []byte(data), 0o600); err != nil {
			t.Fatalf("atomicWrite over an existing file: %v", err)
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != data {
			t.Fatalf("after replace: %q, %v; want %q", got, err, data)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "settings.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory holds %q, want only settings.json", names)
	}
}
