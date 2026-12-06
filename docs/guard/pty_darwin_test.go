// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guarddocs

import (
	"bytes"
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// openPTY opens the master of a new pseudo-terminal and returns it with the slave's path
// (posix_openpt, grantpt, unlockpt, ptsname).
func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	for _, req := range []uintptr{syscall.TIOCPTYGRANT, syscall.TIOCPTYUNLK} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), req, 0); errno != 0 {
			_ = master.Close()
			t.Fatalf("pseudo-terminal ioctl %#x: %v", req, errno)
		}
	}
	var name [128]byte
	//nolint:gosec // G103: the ioctl writes the slave's name into name, which outlives the call.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		_ = master.Close()
		t.Fatalf("ptsname: %v", errno)
	}
	return master, string(name[:bytes.IndexByte(name[:], 0)])
}
