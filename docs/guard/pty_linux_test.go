// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guarddocs

import (
	"os"
	"strconv"
	"syscall"
	"testing"
	"unsafe"
)

// openPTY opens the master of a new pseudo-terminal and returns it with the slave's path
// (posix_openpt, unlockpt, ptsname).
func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	var unlock int32
	var n uint32
	//nolint:gosec // G103: both ioctls read or write an integer that outlives the call.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = master.Close()
		t.Fatalf("unlockpt: %v", errno)
	}
	//nolint:gosec // G103: see above.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); errno != 0 {
		_ = master.Close()
		t.Fatalf("ptsname: %v", errno)
	}
	return master, "/dev/pts/" + strconv.FormatUint(uint64(n), 10)
}
