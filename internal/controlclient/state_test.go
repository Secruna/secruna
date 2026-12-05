// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A temporary file left by a crash, or held by a concurrent writer, must not
// block persisting revocation or the clock offset in later runs.
func TestUpdateStateSurvivesLeftoverTemporaryFile(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "control"), 0o700); err != nil {
		t.Fatal(err)
	}
	device := filepath.Join(home, "control", "device.json")
	if err := os.WriteFile(device, []byte(`{"device_id":"dev_00000000000000000000000001"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(device+".tmp", []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateState(t.Context(), home, "control/device.json", "revoked_at", "2026-11-22T14:31:05Z", false); err != nil {
		t.Fatalf("revocation not persisted: %v", err)
	}
	state, err := readState(t.Context(), home, "control/device.json", false)
	if err != nil {
		t.Fatal(err)
	}
	var at string
	if err = json.Unmarshal(state["revoked_at"], &at); err != nil || at != "2026-11-22T14:31:05Z" {
		t.Fatalf("revoked_at=%q err=%v", at, err)
	}
	entries, err := os.ReadDir(filepath.Join(home, "control"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "device.json" && e.Name() != "device.json.tmp" {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}
