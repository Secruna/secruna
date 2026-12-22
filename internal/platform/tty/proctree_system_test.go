// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package tty

import (
	"os"
	"syscall"
	"testing"
)

// TestSystemPipeStdinTerminalStdout runs System on real descriptors: a pipe as standard input
// with a pseudo-terminal as standard output is refused for its stdin alone.
func TestSystemPipeStdinTerminalStdout(t *testing.T) {
	t.Parallel()
	master, slaveName := openPTY(t)
	defer func() { _ = master.Close() }()
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pseudo-terminal slave: %v", err)
	}
	defer func() { _ = slave.Close() }()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()

	if in := System(slave, slave); !in.StdinTerminal || !in.StdoutTerminal {
		t.Fatalf("terminal on both: stdin %v, stdout %v", in.StdinTerminal, in.StdoutTerminal)
	}
	if in := System(r, slave); in.StdinTerminal || !in.StdoutTerminal {
		t.Fatalf("pipe stdin, terminal stdout: stdin %v, stdout %v", in.StdinTerminal, in.StdoutTerminal)
	}
}

// TestSystemTreeReadsThisProcess reads this test process from the real process tree: the
// production tree must answer for a process of the same user, or Check refuses every person.
func TestSystemTreeReadsThisProcess(t *testing.T) {
	t.Parallel()

	args, parent, err := systemTree().Process(t.Context(), os.Getpid())
	if err != nil || len(args) == 0 || args[0] == "" {
		t.Fatalf("Process(self) = %q, %d, %v", args, parent, err)
	}
	if parent != os.Getppid() {
		t.Fatalf("parent = %d, want %d", parent, os.Getppid())
	}
}
