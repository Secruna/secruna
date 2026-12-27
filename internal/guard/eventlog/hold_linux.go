// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import "syscall"

// openNoAtime opens the head without access times: with relatime, the first read after each overwrite
// updates the access time, which can wait for the file system's journal under the lock (NFR-3.5).
const openNoAtime = syscall.O_NOATIME

// yieldCPU lets other runnable processes go first, so that the lock is taken at the start of a time
// slice: on a machine with more hooks than processors, a holder that the scheduler stops keeps every
// other hook waiting for as long as it is stopped (NFR-3.5). RawSyscall keeps the goroutine on its
// thread; the call returns at once when nothing else can run.
func yieldCPU() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_SCHED_YIELD, 0, 0, 0)
}
