// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"os"
	"syscall"
)

const (
	fallocKeepSize = 0x1  // FALLOC_FL_KEEP_SIZE of fallocate(2), which package syscall does not name
	headBlock      = 4096 // bytes; a head takes about 200
)

// preallocate gives the empty file f its blocks and leaves its size at 0. ext4 (auto_da_alloc)
// allocates and submits delayed blocks inside a rename over an existing file; with the blocks
// allocated beforehand the rename under the lock does not wait for the disk. Best effort: a file
// system without fallocate only loses the speed.
func preallocate(f *os.File) {
	_ = syscall.Fallocate(int(f.Fd()), fallocKeepSize, 0, headBlock)
}
