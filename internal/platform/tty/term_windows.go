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

// openControlling opens the console input and the console output of this process, whatever its
// standard streams are.
func openControlling() (io.ReadWriteCloser, error) {
	return openConsole(os.OpenFile)
}

func openConsole(open func(string, int, os.FileMode) (*os.File, error)) (io.ReadWriteCloser, error) {
	input, err := open("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	output, err := open("CONOUT$", os.O_RDWR, 0) // Go reads the console mode to write text
	if err != nil {
		return nil, errors.Join(err, input.Close())
	}
	return console{input, output}, nil
}

type console struct{ input, output *os.File }

func (c console) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c console) Write(p []byte) (int, error) { return c.output.Write(p) }
func (c console) Close() error                { return errors.Join(c.input.Close(), c.output.Close()) }

// SyscallConn is that of the console input, so that Confirm can discard what was typed ahead.
func (c console) SyscallConn() (syscall.RawConn, error) { return c.input.SyscallConn() }

// flushInput discards the input that fd, a console input, has received and nobody has read.
func flushInput(fd uintptr) error {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("FlushConsoleInputBuffer")
	if r, _, err := proc.Call(fd); r == 0 {
		return err
	}

	return nil
}
