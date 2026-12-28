// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import "syscall"

const ioctlGetTermios = syscall.TCGETS

// tcflsh is the TCFLSH request, which package syscall does not define on amd64.
const tcflsh = 0x540B

// flushInput discards the input that fd, a terminal, has received and nobody has read.
func flushInput(fd uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, tcflsh, syscall.TCIFLUSH); errno != 0 {
		return errno
	}

	return nil
}
