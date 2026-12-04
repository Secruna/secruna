// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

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
