// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package versions

import (
	"os"
	"path/filepath"
	"syscall"
)

// untrusted returns why the file at path, or its directory, may be written
// by a user other than the current user or root (scan-engine §1.3,
// condition 2); "" when neither may. A directory with the sticky bit that
// root owns may be group- or world-writable.
func untrusted(path string) string {
	if writableByOthers(path, false) {
		return "the file is writable by another user"
	}

	if writableByOthers(filepath.Dir(path), true) {
		return "the directory is writable by another user"
	}

	return ""
}

func writableByOthers(path string, dir bool) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return true
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}

	return writableMode(int(st.Uid), os.Getuid(), fi.Mode(), dir)
}

// writableMode decides condition 2 from the owner and the mode: an owner
// other than self or root may write, since the owner can change the mode;
// otherwise a group or other write bit counts, unless dir is a directory
// that root owns and that has the sticky bit.
func writableMode(owner, self int, mode os.FileMode, dir bool) bool {
	if owner != 0 && owner != self {
		return true
	}

	if mode.Perm()&0o022 == 0 {
		return false
	}

	return !dir || mode&os.ModeSticky == 0 || owner != 0
}
