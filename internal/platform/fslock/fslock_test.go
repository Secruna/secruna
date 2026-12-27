// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fslock

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// helperArgs returns the arguments after "--" when the test binary runs as a helper process.
func helperArgs() []string {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+1 >= len(os.Args) || os.Args[i+1] != "fslock-helper" {
		return nil
	}

	return os.Args[i+2:]
}

// TestHelperProcess is not a test: it is the second process of TestAcquireExcludesOtherProcess.
// It tries to take the lock at args[0] with the budget args[1] and exits 0 when it got it, 3
// on ErrTimeout and 4 on any other error. Run as a test, it returns at once.
func TestHelperProcess(_ *testing.T) {
	args := helperArgs()
	if args == nil {
		return
	}

	budget, err := time.ParseDuration(args[1])
	if err != nil {
		os.Exit(4)
	}

	l, err := Acquire(context.Background(), args[0], Options{Budget: budget})

	switch {
	case errors.Is(err, ErrTimeout):
		os.Exit(3)
	case err != nil:
		os.Exit(4)
	}

	if l.Release() != nil {
		os.Exit(4)
	}

	os.Exit(0)
}

// runHelper starts the helper process on path and returns its exit code.
func runHelper(t *testing.T, path string) int {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperProcess$", "--", "fslock-helper", path, "50ms") //nolint:gosec // G702: the test binary runs itself as the helper.

	err := cmd.Run()

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}

	if err != nil {
		t.Fatalf("helper process: %v", err)
	}

	return 0
}

// TestAcquireExcludesOtherProcess: while this process holds the lock, another process cannot
// take it and times out; after Release it can.
func TestAcquireExcludesOtherProcess(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), ".lock")

	l, err := Acquire(t.Context(), path, Options{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	if code := runHelper(t, path); code != 3 {
		t.Errorf("other process while the lock is held: exit %d, want 3 (timeout)", code)
	}

	if err := l.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	if code := runHelper(t, path); code != 0 {
		t.Errorf("other process after release: exit %d, want 0 (acquired)", code)
	}
}

// TestAcquireTimesOut: a second open file of the same process does not get a held lock; the
// back-off starts at 0.1 ms, doubles, is capped at 5 ms and stops once it reaches 500 ms.
func TestAcquireTimesOut(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), ".lock")

	held, err := Acquire(t.Context(), path, Options{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	defer func() { _ = held.Release() }()

	var slept []time.Duration

	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep := func(d time.Duration) { slept = append(slept, d); clk.t = clk.t.Add(d) }

	_, err = Acquire(t.Context(), path, Options{Sleep: sleep, Now: clk.now})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("Acquire on a held lock: %v, want ErrTimeout", err)
	}

	want := []time.Duration{
		100 * time.Microsecond, 200 * time.Microsecond, 400 * time.Microsecond, 800 * time.Microsecond,
		1600 * time.Microsecond, 3200 * time.Microsecond, 5 * time.Millisecond, 5 * time.Millisecond,
	}
	if len(slept) < len(want) || !slices.Equal(slept[:len(want)], want) {
		t.Fatalf("back-off starts %v, want %v", slept[:min(len(slept), len(want))], want)
	}

	var total time.Duration
	for _, d := range slept {
		if d > maxBackoff {
			t.Errorf("back-off step %v exceeds 5 ms", d)
		}

		total += d
	}

	if total != DefaultBudget {
		t.Errorf("total back-off %v: want exactly %v, the last step cut to the budget", total, DefaultBudget)
	}
}

// fakeClock is the injected clock of Acquire.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// TestAcquireBudgetIsWallTime: the budget counts the time that passed, not the steps requested,
// so a sleep that overshoots fourfold and a slow attempt do not stretch the wait beyond it.
func TestAcquireBudgetIsWallTime(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), ".lock")

	held, err := Acquire(t.Context(), path, Options{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	defer func() { _ = held.Release() }()

	clk := &fakeClock{t: time.Unix(0, 0)}
	start := clk.t
	now := func() time.Time {
		clk.t = clk.t.Add(time.Millisecond) // every attempt costs 1 ms

		return clk.t
	}

	_, err = Acquire(t.Context(), path, Options{Now: now, Sleep: func(d time.Duration) { clk.t = clk.t.Add(4 * d) }})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("Acquire on a held lock: %v, want ErrTimeout", err)
	}

	if waited := clk.t.Sub(start); waited > DefaultBudget+4*maxBackoff+2*time.Millisecond {
		t.Errorf("waited %v, want at most the %v budget plus one overshot step", waited, DefaultBudget)
	}
}

// TestAcquireAfterRelease: a released lock is taken again at once, and a cancelled context
// ends the wait on a held one.
func TestAcquireAfterRelease(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), ".lock")

	first, err := Acquire(t.Context(), path, Options{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := Acquire(ctx, path, Options{Sleep: func(time.Duration) {}}); !errors.Is(err, context.Canceled) {
		t.Errorf("Acquire with a cancelled context: %v, want context.Canceled", err)
	}

	if err := first.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	second, err := Acquire(t.Context(), path, Options{Sleep: func(time.Duration) { t.Error("slept on a free lock") }})
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}

	if err := second.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("lock file mode %v, want 0600", mode)
	}
}
