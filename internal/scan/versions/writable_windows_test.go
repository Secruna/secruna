// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package versions

import (
	"os/exec"
	"testing"
)

// allowWriteByOthers adds an allow entry with the write rights to the DACL
// of path, a file or a directory: for the Users group (other false) or for
// Everyone (other true), the Windows form of a group or other write bit.
func allowWriteByOthers(t *testing.T, path string, _, other bool) {
	t.Helper()

	principal := "*S-1-5-32-545" // BUILTIN\Users
	if other {
		principal = "*S-1-1-0" // Everyone
	}

	if out, err := exec.CommandContext(t.Context(), "icacls", path, "/grant", principal+":(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls %s /grant %s:(W): %v\n%s", path, principal, err, out)
	}
}
