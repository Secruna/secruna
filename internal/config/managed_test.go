// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestManagedLocks: lock_settings of a trusted managed configuration fixes control.scan_upload; a change is refused
// naming the IT department and the file is not written; the organisation's lock stays above the managed one.
func TestManagedLocks(t *testing.T) {
	if ManagedLocks(false) != nil {
		t.Error("no lock without lock_settings")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	s := Store{Path: path, Locks: ManagedLocks(true)}
	err := s.Set(t.Context(), "control.scan_upload", "off")
	var locked *LockedError
	if !errors.As(err, &locked) || locked.Source != SourceManaged || !strings.Contains(err.Error(), "your IT department") {
		t.Fatalf("set under lock_settings: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config.yaml written under the lock: %v", err)
	}
	v, err := s.Get(t.Context(), "control.scan_upload")
	if err != nil || v.String() != "on (managed)" {
		t.Errorf("effective value %q, %v; want on (managed)", v.String(), err)
	}
	both := Store{Path: path, Locks: append(OrganisationLocks(true, "acme"), ManagedLocks(true)...)}
	if v, _ := both.Get(t.Context(), "control.scan_upload"); v.Source != SourceOrganisation {
		t.Errorf("organisation above managed: source %s", v.Source)
	}
}
