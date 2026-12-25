// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// platformOf is the GOOS/GOARCH of this machine.
func platformOf() string { return runtime.GOOS + "/" + runtime.GOARCH }

// runNegctl is the negctl command: it reads the benchmark output of a normal
// run and of a run with a sleep in one stage, both measured on this machine,
// and checks that the gate catches both sabotages (negctl). Exit 0 when it
// does, 1 when it does not or an input is unreadable, 2 on a usage error.
func runNegctl(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("negctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	prof := fs.String("profile", "", "ci or m1")
	benchPath := fs.String("bench", "", "go test -bench output of a normal run")
	slowedPath := fs.String("slowed", "", "go test -bench output of a run with a sleep in --stage")
	stage := fs.String("stage", "walk", "the slowed stage")
	factor := fs.Float64("factor", 1.25, "the baseline is the measurement divided by this")
	err := fs.Parse(args)
	p, okProfile := profiles()[*prof]
	known := false
	for _, s := range m1Stages() {
		known = known || s.name == *stage
	}
	if err != nil || fs.NArg() != 0 || !okProfile || *benchPath == "" || *slowedPath == "" || !known ||
		math.IsNaN(*factor) || *factor <= 1+maxRegression/100 || *factor > 10 {
		_, _ = fmt.Fprintln(stderr, "usage: bench negctl --profile ci|m1 --bench FILE --slowed FILE [--stage walk] [--factor F > 1.2]")
		return 2
	}
	cur, err := readBench(*benchPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bench-scan negative control: FAIL: the benchmark output: %v\n", err)
		return 1
	}
	slowed, err := readBench(*slowedPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bench-scan negative control: FAIL: the slowed benchmark output: %v\n", err)
		return 1
	}
	if len(negctl(stdout, p, platformOf(), *stage, *factor, cur, slowed)) > 0 {
		return 1
	}
	return 0
}

// negctl prints the negative control of the gate to w and returns its
// problems; none means evaluate caught both sabotages. First, the slowed run
// (a sleep in stage) must exceed stage's budget and be slower than the normal
// run, so a slowed branch fails whatever the stored baseline holds. Second, a
// baseline derived from the normal run, every stage divided by factor and
// written in the stored baseline format, must fail every stage for regression
// in evaluate, while the run must pass against itself. Both inputs must be
// measurements of platform.
func negctl(w io.Writer, p profile, platform, stage string, factor float64, cur, slowed benchFile) []string {
	var probs []string
	prob := func(format string, a ...any) { probs = append(probs, fmt.Sprintf(format, a...)) }
	pr := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }

	for _, f := range []struct {
		what string
		b    benchFile
	}{{"benchmark output", cur}, {"slowed benchmark output", slowed}} {
		if got := f.b.goos + "/" + f.b.goarch; got != platform {
			prob("the %s is for %s, not %s", f.what, got, platform)
		}
		if f.b.provisional {
			prob("the %s is provisional, not a measurement", f.what)
		}
	}

	m := negctlMeasured()
	knownStage := false
	for _, s := range m1Stages() {
		knownStage = knownStage || s.name == stage
	}
	slowedFails := evaluate(io.Discard, p, platform, m, slowed, slowed)
	v, hasSlowed := slowed.stages[stage]
	if !hasSlowed || !knownStage {
		prob("slowed run: stage %s absent from the slowed benchmark output", stage)
	} else if f := findFailure(slowedFails, "stage "+stage+": median ", "exceeds the limit"); f == "" {
		prob("slowed run: stage %s did not fail its budget", stage)
	} else if cv, hasCur := cur.stages[stage]; hasCur && v <= cv {
		prob("slowed run: stage %s is not slower than the normal run", stage)
	} else {
		pr("slowed run: %s", f)
	}

	derived := benchFile{goos: cur.goos, goarch: cur.goarch, stages: map[string]float64{}}
	for k, val := range cur.stages {
		derived.stages[k] = val / factor
	}
	base, err := parseBench(formatBench(derived))
	var regFails []string
	if err != nil {
		prob("regression: the derived baseline does not parse: %v", err)
	} else {
		regFails = evaluate(io.Discard, p, platform, m, cur, base)
	}
	selfFails := evaluate(io.Discard, p, platform, m, cur, cur)
	for _, s := range m1Stages() {
		if _, ok := cur.stages[s.name]; !ok {
			prob("regression: stage %s absent from the benchmark output", s.name)
			continue
		}
		prefix := "stage " + s.name + ": "
		if err == nil {
			if f := findFailure(regFails, prefix, "above the baseline"); f != "" {
				pr("regression: %s", f)
			} else {
				prob("regression: stage %s did not fail against a baseline %s times faster", s.name, num(factor))
			}
		}
		if f := findFailure(selfFails, prefix, "above the baseline"); f != "" {
			prob("regression: stage %s failed against itself", s.name)
		}
	}

	for _, f := range probs {
		pr("FAIL %s", f)
	}
	verdict := "pass"
	if len(probs) > 0 {
		verdict = fmt.Sprintf("FAIL (%d)", len(probs))
	}
	pr("bench-scan negative control (%s): %s", p.name, verdict)
	return probs
}

// negctlMeasured is a set of fast binary runs used when negctl drives evaluate
// to test the per-stage budget and regression gates.
func negctlMeasured() measured {
	r := make([]run, runCount)
	for i := range r {
		r[i] = run{wall: time.Millisecond, rss: 1e6}
	}
	return measured{repo: r, user: r, version: r, bomb: r}
}

func findFailure(fails []string, prefix, substr string) string {
	for _, f := range fails {
		if strings.HasPrefix(f, prefix) && strings.Contains(f, substr) {
			return f
		}
	}
	return ""
}

// formatBench writes b in the format of a stored baseline (bench/README.md).
func formatBench(b benchFile) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "goos: %s\ngoarch: %s\n%s 5 0 ns/op", b.goos, b.goarch, benchName)
	for _, k := range sortedKeys(b.stages) {
		fmt.Fprintf(&sb, " %s %s-s", strconv.FormatFloat(b.stages[k], 'g', -1, 64), k)
	}
	sb.WriteString("\n")
	return []byte(sb.String())
}
