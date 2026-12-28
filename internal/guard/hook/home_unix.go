// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hook

import (
	"io/fs"
	"syscall"
)

// judgeHome decides from the owner of link, the path as registered, and from
// the owner and mode of dir, the directory it leads to. system is the one
// directory that root owns instead of self.
func judgeHome(link, dir fs.FileInfo, system bool, self int) homeTrust {
	l, lok := link.Sys().(*syscall.Stat_t)
	d, dok := dir.Sys().(*syscall.Stat_t)
	if !lok || !dok || dir.Mode().Perm()&0o022 != 0 {
		return homeForeign
	}
	if system && l.Uid == 0 && d.Uid == 0 {
		return homePrivate
	}
	if int(l.Uid) != self || int(d.Uid) != self {
		return homeForeign
	}
	if dir.Mode().Perm()&0o077 != 0 {
		return homeReadable
	}
	return homePrivate
}
