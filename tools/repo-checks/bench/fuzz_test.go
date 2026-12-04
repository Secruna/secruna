// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"testing"
)

// FuzzParseBench: the parser of benchmark output and baselines never panics,
// and what it accepts has a platform and only finite, non-negative stages.
func FuzzParseBench(f *testing.F) {
	f.Add([]byte(benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)))
	f.Add([]byte("# provisional\ngoos: linux\ngoarch: amd64\nBenchmarkScan10k 5 1 ns/op 1e308 walk-s\n"))
	f.Add([]byte("BenchmarkScan10k-8 5 x"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := parseBench(raw)
		if err != nil {
			return
		}
		if b.goos == "" || b.goarch == "" || len(b.stages) == 0 {
			t.Fatalf("parseBench(%q) accepted an incomplete file: %+v", raw, b)
		}
		for k, v := range b.stages {
			if k == "" || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				t.Fatalf("parseBench(%q) accepted the stage %q = %v", raw, k, v)
			}
		}
	})
}
