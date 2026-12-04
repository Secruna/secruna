// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package versions

import (
	"os"
	"testing"
)

// TestWritableMode is SEC-13 condition 2 over owner and mode, so that the
// cases a test cannot create without root are covered: a root-owned sticky
// directory may be group- or world-writable, and a file or directory owned
// by another user is refused whatever its mode, because that user may
// change the mode.
func TestWritableMode(t *testing.T) {
	t.Parallel()

	const self, other = 501, 502

	for _, tc := range []struct {
		name  string
		owner int
		mode  os.FileMode
		dir   bool
		want  bool
	}{
		{"own file 0755", self, 0o755, false, false},
		{"root file 0755", 0, 0o755, false, false},
		{"own file group-writable", self, 0o775, false, true},
		{"root file other-writable", 0, 0o757, false, true},
		{"other user's file 0755", other, 0o755, false, true},
		{"other user's file 0555", other, 0o555, false, true},
		{"root sticky directory 1777", 0, os.ModeSticky | 0o777, true, false},
		{"root sticky directory 1775", 0, os.ModeSticky | 0o775, true, false},
		{"own sticky directory 1777", self, os.ModeSticky | 0o777, true, true},
		{"other user's sticky directory 1777", other, os.ModeSticky | 0o777, true, true},
		{"root directory 0777 without sticky", 0, 0o777, true, true},
		{"sticky bit on a file does not help", 0, os.ModeSticky | 0o777, false, true},
		{"other user's directory 0555", other, 0o555, true, true},
		{"own directory 0755", self, 0o755, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := writableMode(tc.owner, self, tc.mode, tc.dir); got != tc.want {
				t.Errorf("writableMode(owner %d, %v, dir %v) = %v, want %v", tc.owner, tc.mode, tc.dir, got, tc.want)
			}
		})
	}
}
