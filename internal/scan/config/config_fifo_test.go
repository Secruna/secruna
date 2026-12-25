// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestLoadFIFO: a FIFO at .secruna/scan.yaml or named by --config is
// config_invalid at once. Opening a FIFO for reading blocks until a writer
// appears, so a Load that opens before it checks the file type hangs here
// and the test fails on the test binary's timeout.
func TestLoadFIFO(t *testing.T) {
	t.Parallel()

	unit := t.TempDir()
	if err := os.MkdirAll(filepath.Join(unit, ".secruna"), 0o750); err != nil {
		t.Fatal(err)
	}

	repoFIFO := filepath.Join(unit, RepoConfigPath)
	if err := syscall.Mkfifo(repoFIFO, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		src  Source
	}{
		{"repository file", Source{UnitDir: unit}},
		{"--config file", Source{UnitDir: t.TempDir(), ConfigFile: repoFIFO}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Load(t.Context(), tt.src)
			if got != nil {
				t.Fatal("Load returned a configuration for a FIFO")
			}

			checkInvalid(t, err, "")
		})
	}
}

// TestLoadDevice: a character device named by --config is config_invalid. The
// null device reads as an empty file and /dev/zero never ends, so the error
// must come from the file type.
func TestLoadDevice(t *testing.T) {
	t.Parallel()

	for _, name := range []string{os.DevNull, "/dev/zero"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := Load(t.Context(), Source{UnitDir: t.TempDir(), ConfigFile: name})
			if got != nil {
				t.Fatal("Load returned a configuration for a device")
			}

			checkInvalid(t, err, "")

			if want := "config_invalid: the configuration file cannot be read"; err.Error() != want {
				t.Errorf("error = %q, want %q", err, want)
			}
		})
	}
}
