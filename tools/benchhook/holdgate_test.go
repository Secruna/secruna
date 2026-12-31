// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"strings"
	"testing"
)

// TestHoldPercentileNearestRank: p99.9 of 1,000 holds ignores the single largest one, of 2,000 holds
// it is reached by three, and an empty run has none.
func TestHoldPercentileNearestRank(t *testing.T) {
	t.Parallel()

	ones := func(n int) []float64 { return slices.Repeat([]float64{1}, n) }

	cases := []struct {
		name string
		ms   []float64
		p    float64
		want float64
	}{
		{name: "one outlier in 1000", ms: append(ones(999), 300), p: 99.9, want: 1},
		{name: "two outliers in 1000", ms: append(ones(998), 150, 300), p: 99.9, want: 150},
		{name: "three outliers in 2000", ms: append(ones(1997), 150, 150, 312), p: 99.9, want: 150},
		{name: "p99 of 100", ms: append(ones(99), 50), p: 99, want: 1},
		{name: "rounded to microseconds", ms: []float64{0.12345}, p: 99.9, want: 0.123},
		{name: "empty", ms: nil, p: 99.9, want: 0},
	}

	for _, tc := range cases {
		if got := holdPercentile(tc.ms, tc.p); got != tc.want {
			t.Errorf("%s: holdPercentile = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestConcurrencyMaximumIsReportedNotGated: a maximum far above every percentile limit (one
// descheduling of the lock holder, like the 312 ms of a hosted macOS run) is no violation while p99
// and p99.9 stay inside 20 and 100 ms (NFR-3.5, ADR 0038); the record and chain gates still apply.
func TestConcurrencyMaximumIsReportedNotGated(t *testing.T) {
	t.Parallel()

	rep, err := runConcurrency(t.Context(), testConcurrency(t, oneMS, -1))
	if err != nil {
		t.Fatalf("runConcurrency: %v", err)
	}

	rep.Hold.P99, rep.HoldP999, rep.Hold.Max = 19.9, 99.9, 312
	if v := concurrencyViolations(rep); len(v) != 0 {
		t.Fatalf("violations with p99 19.9, p99.9 99.9 and maximum 312 ms: %q, want none", v)
	}

	rep.Records--
	if v := strings.Join(concurrencyViolations(rep), "\n"); !strings.Contains(v, "99 records, want 100") {
		t.Fatalf("violations %q do not name the lost record", v)
	}
}
