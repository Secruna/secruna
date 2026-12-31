// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"slices"
)

// holdPercentile is the nearest-rank percentile p of ms, rounded to microseconds like summarize;
// 0 when ms is empty. The lock hold gate of NFR-3.5 reads p99 and p99.9 (ADR 0038); summarize
// has no p99.9 because the latency report keeps its schema.
func holdPercentile(ms []float64, p float64) float64 {
	if len(ms) == 0 {
		return 0
	}

	sorted := slices.Sorted(slices.Values(ms))
	i := int(math.Ceil(p*float64(len(sorted))/100)) - 1

	return round(sorted[min(max(i, 0), len(sorted)-1)])
}
