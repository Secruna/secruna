// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// isTerminal reports whether fd is a console: its console mode can be read.
func isTerminal(fd uintptr) bool {
	var mode uint32

	return syscall.GetConsoleMode(syscall.Handle(fd), &mode) == nil
}

// console is the console of this process: Windows has one handle to read it and one to write it.
type console struct{ in, out *os.File }

func (c console) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c console) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c console) Close() error                { return errors.Join(c.in.Close(), c.out.Close()) }

// openControlling opens the console input and the console output of this process, whatever its
// standard streams are.
func openControlling() (io.ReadWriteCloser, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0) // Go reads the console mode to write text
	if err != nil {
		_ = in.Close()
		return nil, err
	}
	return console{in: in, out: out}, nil
}
