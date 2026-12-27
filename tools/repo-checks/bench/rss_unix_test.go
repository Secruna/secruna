// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"context"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary be the launcher, which is this program started
// again. syscall.Exit skips the second that a race build sleeps in os.Exit.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == launchArg {
		syscall.Exit(runMain(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// TestMeasureExcludesHarnessMemory: the peak RSS is that of the measured
// process, not that of the gate, which a child inherits on Linux; a process
// that does use the memory is still measured with it.
func TestMeasureExcludesHarnessMemory(t *testing.T) {
	t.Parallel()

	held := make([]byte, 400<<20)
	for i := 0; i < len(held); i += 4096 {
		held[i] = 1
	}
	small, err := measureRuns(t.Context(), []string{"/usr/bin/true"}, nil, 1, nil)
	runtime.KeepAlive(held)
	if err != nil {
		t.Fatal(err)
	}
	if small[0].rss >= 200e6 {
		t.Errorf("/usr/bin/true: peak RSS %d bytes, want less than 200 MB: the memory of the gate is counted", small[0].rss)
	}

	large, err := measureRuns(t.Context(), []string{"/bin/dd", "if=/dev/zero", "of=/dev/null", "bs=314572800", "count=1"}, nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if large[0].rss < 300e6 {
		t.Errorf("dd with a 300 MiB block: peak RSS %d bytes, want at least 300 MB", large[0].rss)
	}
}

// TestMeasureStopsTheRun: a run that is cut off is killed, not left behind
// holding the report pipe open.
func TestMeasureStopsTheRun(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := measureRuns(ctx, []string{"/bin/sleep", "60"}, nil, 1, func([]byte) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "run 1 did not exit 0") {
		t.Errorf("error %v, want run 1 did not exit 0", err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("the cut-off run ended after %s: it was not killed", d)
	}
}
