// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package tty

import (
	"io"
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether fd is a terminal: its terminal attributes can be read.
func isTerminal(fd uintptr) bool {
	var t syscall.Termios

	//nolint:gosec // G103: the ioctl writes the attributes into t, which outlives the call.
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGetTermios, uintptr(unsafe.Pointer(&t)))

	return errno == 0
}

// openControlling opens the controlling terminal of this process.
func openControlling() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}
