// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fslock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// Back-off of Acquire (guard-runtime §8.5 step 2).
const (
	// DefaultBudget is the longest total wait before Acquire gives up.
	DefaultBudget = 500 * time.Millisecond
	firstBackoff  = 100 * time.Microsecond
	maxBackoff    = 5 * time.Millisecond
)

// ErrTimeout is returned by Acquire when another holder kept the lock for the whole budget.
var ErrTimeout = errors.New("fslock: the lock was not acquired within the budget")

// Options tunes Acquire. The zero value is the design's behaviour.
type Options struct {
	// Sleep waits between two attempts; nil is time.Sleep. Tests inject a recorder.
	Sleep func(time.Duration)
	// Now measures the wait against the budget; nil is time.Now. Tests inject a clock.
	Now func() time.Time
	// Budget is the longest total wait, attempts included, after at least one retry; zero is DefaultBudget.
	Budget time.Duration
}

// Lock is a held exclusive advisory lock on one file.
type Lock struct {
	f *os.File
}

// Acquire opens path (mode 0600) and takes an exclusive advisory lock without blocking, backing off
// from 0.1 ms doubling to 5 ms until the budget of elapsed time is spent, the last step cut to
// what is left; ErrTimeout when still held, ctx's error when done.
func Acquire(ctx context.Context, path string, opt Options) (*Lock, error) {
	sleep, now, budget := opt.Sleep, opt.Now, opt.Budget
	if sleep == nil {
		sleep = time.Sleep
	}

	if now == nil {
		now = time.Now
	}

	if budget <= 0 {
		budget = DefaultBudget
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the lock file is a designed path.
	if err != nil {
		return nil, fmt.Errorf("fslock: open the lock file: %w", err)
	}

	start, retried := now(), false

	for step := firstBackoff; ; step = min(2*step, maxBackoff) {
		if err := ctx.Err(); err != nil {
			_ = f.Close()

			return nil, fmt.Errorf("fslock: %w", err)
		}

		ok, err := tryLock(f)
		if err != nil {
			_ = f.Close()

			return nil, fmt.Errorf("fslock: lock: %w", err)
		}

		if ok {
			return &Lock{f: f}, nil
		}

		elapsed := now().Sub(start)
		if retried && elapsed >= budget {
			_ = f.Close()

			return nil, ErrTimeout
		}

		sleep(max(min(step, budget-elapsed), 0))
		retried = true
	}
}

// Release unlocks and closes the file. A Lock is released once.
func (l *Lock) Release() error {
	uerr := unlock(l.f)
	cerr := l.f.Close()

	if err := errors.Join(uerr, cerr); err != nil {
		return fmt.Errorf("fslock: release: %w", err)
	}

	return nil
}
