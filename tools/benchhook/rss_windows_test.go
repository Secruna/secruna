// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// TestWindowsPeakRSS requires a measurement from a real Windows process.
func TestWindowsPeakRSS(t *testing.T) {
	s, err := timeCommand(t.Context(), spawnTimeout, overheadCommand)
	if err != nil || s.RSSKiB <= 0 {
		t.Fatalf("Windows peak RSS = %d KiB, error %v", s.RSSKiB, err)
	}
}
