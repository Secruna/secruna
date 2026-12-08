// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeTime is a clock that only the limiter's sleep moves.
type fakeTime struct {
	mu     sync.Mutex
	now    time.Time
	slept  []time.Duration
	onNow  func() // called by now, outside the lock; may be nil
	limits *limiter
}

func newFakeTime() *fakeTime {
	f := &fakeTime{now: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)}
	f.limits = newLimiter(f.Now, f.Sleep)

	return f
}

func (f *fakeTime) Now() time.Time {
	f.mu.Lock()
	now, hook := f.now, f.onNow
	f.mu.Unlock()

	if hook != nil {
		hook()
	}

	return now
}

func (f *fakeTime) Sleep(_ context.Context, d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.slept = append(f.slept, d)
	f.now = f.now.Add(d)

	return nil
}

func (f *fakeTime) sleeps() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]time.Duration(nil), f.slept...)
}

func limits(remaining int, reset time.Time) http.Header {
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
	h.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

	return h
}

// TestEarlierResetReplacesAFarFutureOne checks that one answer with a
// far-future reset does not hide the real budget: a later answer with an
// earlier reset and nothing remaining stops the next request until that
// reset, and a late answer of the same window never raises the count.
func TestEarlierResetReplacesAFarFutureOne(t *testing.T) {
	t.Parallel()

	f := newFakeTime()
	l, ctx := f.limits, t.Context()
	start := f.Now()
	reset := start.Add(10 * time.Minute)

	if err := l.acquire(ctx, resourceCore); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	l.release(resourceCore, limits(4000, start.Add(30*24*time.Hour)), 0) // anomalous: a month away

	// Two requests in flight; the second answer is a late one of the same
	// window and must not raise the count.
	for range 2 {
		if err := l.acquire(ctx, resourceCore); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	}

	l.release(resourceCore, limits(0, reset), 0)
	l.release(resourceCore, limits(3, reset), 0)

	if err := l.acquire(ctx, resourceCore); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	if got := f.sleeps(); len(got) != 1 || got[0] != 10*time.Minute {
		t.Errorf("sleeps before the fourth request = %v, want one of 10m to the real reset", got)
	}
}

// TestRetryAfterIsSetBeforeWaitersWake checks that a request waiting for a
// slot, woken by the end of a request whose answer asked for a pause, does
// not leave before that pause is over.
func TestRetryAfterIsSetBeforeWaitersWake(t *testing.T) {
	t.Parallel()

	f := newFakeTime()
	l, ctx := f.limits, t.Context()

	// The first request takes the only slot of an unknown budget.
	if err := l.acquire(ctx, resourceCore); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	waiting := make(chan struct{})

	var once sync.Once

	f.mu.Lock()
	f.onNow = func() { once.Do(func() { close(waiting) }) }
	f.mu.Unlock()

	done := make(chan error, 1)

	go func() { done <- l.acquire(ctx, resourceCore) }()

	// The second request has read the clock under the limiter's lock, so
	// it waits on the channel that the release below closes.
	<-waiting

	l.release(resourceCore, nil, time.Minute) // a 429 with retry-after 60

	if err := <-done; err != nil {
		t.Fatalf("acquire: %v", err)
	}

	if got := f.sleeps(); len(got) != 1 || got[0] != time.Minute {
		t.Errorf("sleeps of the waiting request = %v, want the 1m pause before it leaves", got)
	}
}
