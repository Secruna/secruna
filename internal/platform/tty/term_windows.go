// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"io"
	"os"
	"syscall"
)

// isTerminal reports whether fd is a console: its console mode can be read.
func isTerminal(fd uintptr) bool {
	var mode uint32

	return syscall.GetConsoleMode(syscall.Handle(fd), &mode) == nil
}

// openControlling opens the console input of this process.
func openControlling() (io.ReadWriteCloser, error) {
	return os.OpenFile("CONIN$", os.O_RDWR, 0)
}

// flushInput discards the input that fd, a console input, has received and nobody has read.
func flushInput(fd uintptr) error {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("FlushConsoleInputBuffer")
	if r, _, err := proc.Call(fd); r == 0 {
		return err
	}

	return nil
}
