// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fuzzbound

import (
	"flag"
	"fmt"
	"math"
	"runtime/metrics"
	"testing"
	"time"
)

const (
	maxTime = time.Second
	maxHeap = 300 << 20
	// sampleEvery is the time between two readings of the heap during a call.
	sampleEvery = 10 * time.Millisecond
)

// Check runs the call of a parser on one input. In a fuzz run it fails the
// test when the call does not return within the time bound or when the heap is
// above its bound during the call or after it. In an ordinary run of the seeds
// it only runs the call, because the clock and the other tests of the process
// would decide the result.
func Check(t testing.TB, run func()) {
	t.Helper()

	if f := flag.Lookup("test.fuzz"); f == nil || f.Value.String() == "" {
		run()

		return
	}

	deadline := time.NewTimer(maxTime)
	defer deadline.Stop()

	sample := time.NewTicker(sampleEvery)
	defer sample.Stop()

	if problem := exceeded(run, deadline.C, sample.C, heapBytes); problem != "" {
		t.Fatal(problem)
	}
}

// CheckHeap fails the test when the heap is above its bound now.
func CheckHeap(t testing.TB) {
	t.Helper()

	if problem := heapProblem(heapBytes()); problem != "" {
		t.Fatal(problem)
	}
}

// exceeded names the bound that run does not keep, or returns "". It does not
// wait for a call that is out of bounds.
func exceeded(run func(), deadline, sample <-chan time.Time, heap func() uint64) string {
	done := make(chan struct{})

	go func() {
		defer close(done)
		run()
	}()

	for {
		select {
		case <-done:
			return heapProblem(heap())
		case <-sample:
			if problem := heapProblem(heap()); problem != "" {
				return problem
			}
		case <-deadline:
			return fmt.Sprintf("the call did not return within %v", maxTime)
		}
	}
}

func heapProblem(size uint64) string {
	if size <= maxHeap {
		return ""
	}

	return fmt.Sprintf("the heap is %d bytes, above %d", size, maxHeap)
}

// heapBytes is the size of the live and not yet collected heap objects.
func heapBytes() uint64 {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)

	if sample[0].Value.Kind() != metrics.KindUint64 {
		return math.MaxUint64 // an unreadable heap is not below the bound
	}

	return sample[0].Value.Uint64()
}
