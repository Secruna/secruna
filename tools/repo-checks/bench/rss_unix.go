// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

// resultFD is the file descriptor on which the launcher reports.
const resultFD = 3

// launchRun runs argv once with env through a launcher, this program started
// again with launchArg. On Linux a process starts with the peak RSS of the one
// that started it, so a direct child would be measured with the memory of the
// gate; the launcher adds only its own few MB.
func launchRun(ctx context.Context, argv, env []string, stdout io.Writer) (run, error) {
	self, err := os.Executable()
	if err != nil {
		return run{}, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return run{}, err
	}
	defer func() { _ = r.Close() }()
	cmd := exec.CommandContext(ctx, self, append([]string{launchArg}, argv...)...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, stdout, io.Discard
	cmd.ExtraFiles = []*os.File{w}
	// A cut-off kills the group: the launcher and the process it measures.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	err = cmd.Run()
	_ = w.Close()
	if err != nil {
		return run{}, err
	}
	var wall, rss int64
	if _, err := fmt.Fscanf(r, "%d %d\n", &wall, &rss); err != nil || wall <= 0 || rss <= 0 {
		return run{}, errors.New("the launcher reported no measurement")
	}
	return run{wall: time.Duration(wall), rss: rss}, nil
}

// launch is the launcher: it runs argv, passes its standard output through and
// writes the wall time in ns and the peak RSS in bytes to resultFD. Exit 0
// only when the process exited 0 and was measured.
func launch(ctx context.Context, argv []string) int {
	if len(argv) == 0 {
		return 2
	}
	syscall.CloseOnExec(resultFD)
	result := os.NewFile(resultFD, "result")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G702: the binary under test, named by the operator; no shell.
	cmd.Stdout = os.Stdout
	start := time.Now()
	err := cmd.Run()
	wall := time.Since(start)
	if err != nil {
		return 1
	}
	rss, err := peakRSS(cmd.ProcessState)
	if err != nil {
		return 1
	}
	if _, err := fmt.Fprintf(result, "%d %d\n", wall.Nanoseconds(), rss); err != nil {
		return 1
	}
	return 0
}

// peakRSS reads the peak resident set size of a finished process in bytes:
// ru_maxrss of wait4, the figure /usr/bin/time reports. Linux counts it in
// KiB, macOS in bytes.
func peakRSS(ps *os.ProcessState) (int64, error) {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil || ru.Maxrss <= 0 {
		return 0, errors.New("the peak RSS cannot be read")
	}
	if runtime.GOOS == "linux" {
		return ru.Maxrss * 1024, nil
	}
	return ru.Maxrss, nil
}
