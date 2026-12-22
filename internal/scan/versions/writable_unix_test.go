// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package versions

import (
	"os"
	"testing"
)

// allowWriteByOthers gives the group (other false) or every user (other
// true) the write bit on path, a file or a directory (dir).
func allowWriteByOthers(t *testing.T, path string, dir, other bool) {
	t.Helper()

	mode := os.FileMode(0o770)
	switch {
	case other && dir:
		mode = 0o707
	case other:
		mode = 0o702
	}

	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
