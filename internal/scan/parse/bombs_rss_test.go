// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package parse_test

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
)

// rssChildArg marks the child process of TestBombsResidentMemory.
const rssChildArg = "bombs-rss-child"

// TestBombsResidentMemory runs the bomb set alone in a child process, which
// holds its own peak resident memory below the ceiling (SEC-12, NFR-0.16).
// TestBombs itself samples only the Go heap.
func TestBombsResidentMemory(t *testing.T) {
	if slices.Contains(flag.Args(), rssChildArg) {
		t.Run("set", TestBombs)

		peak := peakResident(t)
		t.Logf("peak resident memory %d bytes (ceiling %d bytes)", peak, maxSetHeap)

		if peak >= maxSetHeap {
			t.Errorf("peak resident memory %d bytes, want less than %d", peak, maxSetHeap)
		}

		return
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("find the test binary: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestBombsResidentMemory$", "-test.v", rssChildArg)

	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestBombsResidentMemory ")) {
		t.Fatalf("the child run of the bomb set did not pass: %v\n%s", err, out)
	}

	t.Logf("child run:\n%s", out)
}

// peakResident returns the peak resident memory of this process in bytes. On
// Linux it is VmHWM: ru_maxrss of a child also counts the peak of the parent
// that started it, here a test process with other memory-heavy tests.
func peakResident(t *testing.T) int64 {
	t.Helper()

	if runtime.GOOS == "linux" {
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatalf("read the process status: %v", err)
		}

		m := regexp.MustCompile(`(?m)^VmHWM:\s+(\d+) kB$`).FindSubmatch(status)
		if m == nil {
			t.Fatal("the process status has no VmHWM")
		}

		kib, err := strconv.ParseInt(string(m[1]), 10, 64)
		if err != nil {
			t.Fatalf("VmHWM: %v", err)
		}

		return kib * 1024
	}

	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil || ru.Maxrss <= 0 {
		t.Fatalf("the peak resident memory cannot be read: %d, %v", ru.Maxrss, err)
	}

	return ru.Maxrss // macOS counts bytes
}
