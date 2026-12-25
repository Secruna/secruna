// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestSaveDeviceFaultLeavesNoRecord injects a fault into each step of SaveDevice that a test can break on every
// system. The save must fail, and neither a device record nor its temporary file may remain: ReadDevice then
// reports the machine as not enrolled.
func TestSaveDeviceFaultLeavesNoRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject func(t *testing.T, home string, d *Device) context.Context
	}{
		{"cancelled", func(t *testing.T, _ string, _ *Device) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		}},
		{"invalid key set", func(t *testing.T, _ string, d *Device) context.Context {
			d.Keyset = []byte(`{}`)
			return t.Context()
		}},
		{"control directory cannot be created", func(t *testing.T, home string, _ *Device) context.Context {
			writeFault(t, filepath.Join(home, "control"))
			return t.Context()
		}},
		{"record cannot be replaced", func(t *testing.T, home string, _ *Device) context.Context {
			writeFault(t, filepath.Join(home, "control", "device.json", "occupied"))
			return t.Context()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			d := deviceFixture(t)
			ctx := tc.inject(t, home, &d)
			if err := SaveDevice(ctx, home, d); err == nil {
				t.Fatal("SaveDevice succeeded despite the fault")
			}
			err := filepath.WalkDir(home, func(path string, e fs.DirEntry, err error) error {
				if err == nil && !e.IsDir() && (e.Name() == "device.json" || e.Name() == "device.json.tmp") {
					t.Errorf("left behind: %s", path)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ReadDevice(t.Context(), home); err == nil {
				t.Errorf("ReadDevice after the failed save: %+v, want an error", got)
			}
		})
	}
}

// TestSaveDeviceFaultKeepsPreviousRecord: a failed save of an enrolled device leaves its record unchanged.
func TestSaveDeviceFaultKeepsPreviousRecord(t *testing.T) {
	home := t.TempDir()
	d := deviceFixture(t)
	if err := SaveDevice(t.Context(), home, d); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "control", "device.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d.Label = "acme-2"
	d.Keyset = []byte(`{}`)
	if err := SaveDevice(t.Context(), home, d); err == nil {
		t.Fatal("SaveDevice accepted an invalid key set")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("record after the failed save: %q (%v), want it unchanged", after, err)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("temporary record: %v, want none", err)
	}
}

// writeFault puts a file at path, where SaveDevice needs a directory or a replaceable record.
func writeFault(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func deviceFixture(t *testing.T) Device {
	t.Helper()
	return Device{
		Schema: "secruna.device/v1", DeviceID: vectorDevice, OrgID: vectorOrg, OrgName: "acme", User: "Alice",
		ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Keyset: syncVectors(t)["BV-01"].KeySet, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}
}
