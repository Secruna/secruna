// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package doctor

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDoctorStateDirectoryMode: the hook refuses a state directory that other
// users can read or write (guard-runtime §2.1 rule 5), so check 10 fails on it
// and says how to repair it, although the registration itself is intact.
func TestDoctorStateDirectoryMode(t *testing.T) {
	for _, tc := range []struct {
		perm   fs.FileMode
		status string
	}{{0o700, StatusOK}, {0o755, StatusFail}, {0o770, StatusFail}} {
		t.Run(tc.perm.String(), func(t *testing.T) {
			home, file := t.TempDir(), filepath.Join(t.TempDir(), "hooks.json")
			write(t, file, clientFile(t, "codex", "/usr/bin/secruna", home, true, false))
			manifest := fmt.Sprintf(`{"state_home":%q,"installs":[{"client":"codex","files":[{"path":%q,"format":"json"}]}]}`, home, file)
			write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))
			if err := os.Chmod(home, tc.perm); err != nil {
				t.Fatal(err)
			}
			installs, err := readInstalls(home)
			if err != nil || len(installs) != 1 {
				t.Fatalf("read manifest: %v", err)
			}
			got := checkInstallHome(t.Context(), installs[0])
			if got.Status != tc.status || tc.status == StatusFail && (!strings.Contains(got.Detail, "state directory") || !strings.Contains(got.Remedy, "0700")) {
				t.Fatalf("home check: %+v, want %s", got, tc.status)
			}
		})
	}
}
