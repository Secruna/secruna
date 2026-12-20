// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import "testing"

// TestEvaluateLoadsBuiltinRunnerOnce asserts that evaluating cases does not
// compile the built-in rule set again for each case: every case paid a full
// load before, which grew with each rule and pushed the suites that run the
// cases (this package and the rules test command) past the test timeout.
func TestEvaluateLoadsBuiltinRunnerOnce(t *testing.T) {
	for range 3 {
		if _, _, err := evaluate(t.Context(), nil, nil); err != nil {
			t.Fatalf("evaluate: %v", err)
		}
	}
	if n := builtinRunnerLoads.Load(); n != 1 {
		t.Fatalf("built-in runner loaded %d times in this process, want 1", n)
	}
}
