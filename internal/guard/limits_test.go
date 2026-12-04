// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"os"
	"testing"
)

// TestLimitsIsTheSourceFile: the embedded text is limits.txt byte for byte and ends with a
// newline (SEC-2); the golden test of the command is internal/cli/guard_limits_test.go.
func TestLimitsIsTheSourceFile(t *testing.T) {
	want, err := os.ReadFile("limits.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := Limits(); got != string(want) || len(got) == 0 || got[len(got)-1] != '\n' {
		t.Errorf("Limits() differs from limits.txt or lacks the final newline:\n%s", got)
	}
}
