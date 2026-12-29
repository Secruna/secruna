// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fuzzbound

import (
	"strings"
	"testing"
	"time"
)

// fired is the channel of a timer that has run out.
func fired() <-chan time.Time {
	c := make(chan time.Time, 1)
	c <- time.Time{}

	return c
}

// Each bound is reported, during a call as well as after it, and a call within
// the bounds is not. The channels stand for the clock.
func TestExceeded(t *testing.T) {
	t.Parallel()

	const small, large = maxHeap, maxHeap + 1

	for _, tc := range []struct {
		name             string
		hangs            bool
		deadline, sample <-chan time.Time
		heap             []uint64 // one value per reading, in order
		want             string
	}{
		{name: "within the bounds", heap: []uint64{small}},
		{name: "hangs", hangs: true, deadline: fired(), want: "did not return within 1s"},
		{name: "heap after the call", heap: []uint64{large}, want: "heap is 314572801 bytes"},
		{name: "heap during a call that hangs", hangs: true, sample: fired(), heap: []uint64{large}, want: "heap is 314572801 bytes"},
		{name: "small heap during a call that hangs", hangs: true, sample: fired(), heap: []uint64{small}, want: "did not return within 1s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			deadline := make(chan time.Time, 1)
			readings := tc.heap
			heap := func() uint64 {
				value := readings[0]
				if readings = readings[1:]; len(readings) == 0 && tc.hangs {
					deadline <- time.Time{} // the reading was in bounds: only the deadline ends the call
				}

				return value
			}

			if tc.deadline == nil {
				tc.deadline = deadline
			}

			got := exceeded(func() {
				if tc.hangs {
					<-release
				}
			}, tc.deadline, tc.sample, heap)
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("exceeded = %q, want %q", got, tc.want)
			}
		})
	}
}

// The heap metric exists in the toolchain in use: a missing one reads as the
// largest value, which no bound admits.
func TestHeapBytes(t *testing.T) {
	t.Parallel()

	if got := heapBytes(); got == 0 || got > 1<<40 {
		t.Errorf("heapBytes = %d, want the heap of this process", got)
	}
}

// Outside a fuzz run Check runs the call once, before it returns, and reads no
// clock.
func TestCheckRunsTheCall(t *testing.T) {
	t.Parallel()

	calls := 0
	Check(t, func() { calls++ })

	if calls != 1 {
		t.Errorf("the call ran %d times, want 1", calls)
	}
}
