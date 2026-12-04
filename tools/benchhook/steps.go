// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// stepCount is the number of steps of guard-runtime §2.2 (0 to 12).
const stepCount = 13

// stepRow is the aggregate of one step over a run (§20.2).
type stepRow struct {
	Step string  `json:"step"`
	N    int     `json:"n"`
	P50  float64 `json:"p50_ms"`
	P95  float64 `json:"p95_ms"`
	Mean float64 `json:"mean_ms"`
}

func stepKey(n int) string { return fmt.Sprintf("step_%02d_ms", n) }

// parseSteps reads the timing line that a benchsteps build writes to standard error: the last
// line that is a JSON object. Every one of the 13 steps must be present as a non-negative
// number; anything else is an error, never a zero.
func parseSteps(stderr []byte) ([stepCount]float64, error) {
	var out [stepCount]float64

	lines := bytes.Split(bytes.TrimSpace(stderr), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if !bytes.HasPrefix(line, []byte("{")) {
			continue
		}

		var m map[string]float64
		if err := json.Unmarshal(line, &m); err != nil {
			return out, errors.New("the step timing line is not a JSON object of numbers")
		}

		for n := range out {
			ms, ok := m[stepKey(n)]
			if !ok || ms < 0 || math.IsNaN(ms) {
				return out, fmt.Errorf("the step timing line lacks %s", stepKey(n))
			}

			out[n] = ms
		}

		return out, nil
	}

	return out, errors.New("no step timing line: build the binary with -tags benchsteps")
}

// aggregateSteps returns p50, p95 and the mean of every step over lines.
func aggregateSteps(lines [][stepCount]float64) []stepRow {
	rows := make([]stepRow, 0, stepCount)

	for n := range stepCount {
		ms := make([]float64, 0, len(lines))
		sum := 0.0

		for _, l := range lines {
			ms = append(ms, l[n])
			sum += l[n]
		}

		s, mean := summarize(ms), 0.0
		if len(lines) > 0 {
			mean = round(sum / float64(len(lines)))
		}

		rows = append(rows, stepRow{Step: stepKey(n), N: s.N, P50: s.P50, P95: s.P95, Mean: mean})
	}

	return rows
}

// printSteps writes the step table, one line per step.
func printSteps(w io.Writer, rows []stepRow) error {
	if _, err := fmt.Fprintf(w, "%-12s %6s %9s %9s %9s", "step", "n", "p50_ms", "p95_ms", "mean_ms"); err != nil {
		return err
	}

	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "\n%-12s %6d %9.3f %9.3f %9.3f", r.Step, r.N, r.P50, r.P95, r.Mean); err != nil {
			return err
		}
	}

	_, err := fmt.Fprintln(w)

	return err
}
