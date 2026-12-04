// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseStepsTakesTheLastJSONLine(t *testing.T) {
	t.Parallel()

	got, err := parseSteps([]byte("a message for the user\n" + stepLine(0.5)))
	if err != nil {
		t.Fatal(err)
	}

	for n, ms := range got {
		if ms != 0.5 {
			t.Errorf("step %d = %g, want 0.5", n, ms)
		}
	}
}

// TestParseStepsFailsClosed: a line without all 13 steps, or none, is an error, not zeros.
func TestParseStepsFailsClosed(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		"", "not json\n", `{"step_00_ms":1}` + "\n", strings.Replace(stepLine(1), `"step_12_ms":1`, `"step_12_ms":"x"`, 1),
		strings.Replace(stepLine(1), `"step_05_ms":1`, `"step_05_ms":-1`, 1),
	} {
		if _, err := parseSteps([]byte(in)); err == nil {
			t.Errorf("parseSteps(%q): no error", in)
		}
	}
}

func TestAggregateAndPrintSteps(t *testing.T) {
	t.Parallel()

	var lines [][13]float64

	for i := 1; i <= 100; i++ {
		var l [13]float64
		for n := range l {
			l[n] = float64(i * (n + 1))
		}

		lines = append(lines, l)
	}

	rows := aggregateSteps(lines)
	if len(rows) != 13 || rows[0].P50 != 50 || rows[0].P95 != 95 || rows[12].P95 != 95*13 || rows[0].Mean != 50.5 {
		t.Fatalf("rows = %+v", rows)
	}

	var out bytes.Buffer
	if err := printSteps(&out, rows); err != nil {
		t.Fatal(err)
	}

	if strings.Count(out.String(), "\nstep_") != 13 {
		t.Errorf("printed table:\n%s", out.String())
	}
}
