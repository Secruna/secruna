// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"syscall"
	"unsafe"
)

const ioctlGetTermios = syscall.TIOCGETA

// flushInput discards the input that fd, a terminal, has received and nobody has read.
func flushInput(fd uintptr) error {
	queue := int32(1) // FREAD: the input queue

	//nolint:gosec // G103: the ioctl reads the queue selector, which outlives the call.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCFLUSH, uintptr(unsafe.Pointer(&queue))); errno != 0 {
		return errno
	}

	return nil
}
