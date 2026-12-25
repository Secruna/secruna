// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxBenchBytes bounds a benchmark output or a baseline file.
const maxBenchBytes = 1 << 20

// benchName is the benchmark whose per-stage metrics the gate reads.
const benchName = "BenchmarkScan10k"

// maxRegression is the largest slow-down of a stage against the baseline
// that passes, in per cent (NFR-0.5).
const maxRegression = 20.0

// engineStage is the metric of BenchmarkScan10k that times the shipped
// engine.Scan over the same tree in the same iteration. The stage times come
// from a copy of the steps of scanUnit; when engine.Scan takes more than
// driftFactor times the timed stages walk to rules plus driftSlack seconds,
// a step of the shipped pipeline is outside every stage and the gate fails.
const (
	engineStage = "engine"
	driftFactor = 1.25
	driftSlack  = 0.1
)

// stageBudget is the M1 budget of one stage (scan-engine.md §11.2).
type stageBudget struct {
	name    string
	seconds float64
}

// m1Stages are the per-stage budgets of the 10,000-file case on the M1
// reference, in the order of the pipeline.
func m1Stages() []stageBudget {
	return []stageBudget{{"walk", 0.8}, {"git-index", 0.2}, {"parse-model", 1.5}, {"rules", 1.0}, {"report", 0.3}}
}

// profile holds the limits of one reference machine (NFR-0.5).
type profile struct {
	name                string
	repo, user, version time.Duration // median wall-time limits
	bomb                time.Duration // the same for the parser-bomb set (§13.4)
	rssBytes            int64         // a repository scan fails at this peak RSS
	stageFactor         float64       // multiplier of the M1 stage budgets
}

// profiles are the CI runner (twice the M1 stage budgets, NFR-1.1 CI
// figure) and the M1 developer machine.
func profiles() map[string]profile {
	return map[string]profile{
		"ci": {name: "ci", repo: 10 * time.Second, user: 2 * time.Second, version: 100 * time.Millisecond, bomb: 10 * time.Second, rssBytes: 300e6, stageFactor: 2},
		"m1": {name: "m1", repo: 5 * time.Second, user: 2 * time.Second, version: 100 * time.Millisecond, bomb: 10 * time.Second, rssBytes: 300e6, stageFactor: 1},
	}
}

// run is one timed execution of the binary.
type run struct {
	wall time.Duration
	rss  int64 // peak resident set size in bytes
}

// measured holds the runs of the four end-to-end cases.
type measured struct{ repo, user, version, bomb []run }

// benchFile is a parsed go test -bench output or stored baseline.
type benchFile struct {
	goos, goarch string
	provisional  bool               // a "# provisional" line: not a measurement
	stages       map[string]float64 // stage name → median seconds
}

// parseBench reads the BenchmarkScan10k line of go test -bench output. It
// fails on anything it cannot read: no platform, no or two benchmark lines,
// a failed run, a metric that is not a finite non-negative number, a repeated
// stage. Errors never echo the input.
func parseBench(data []byte) (benchFile, error) {
	if len(data) > maxBenchBytes {
		return benchFile{}, errors.New("larger than 1 MiB")
	}
	var b benchFile
	lines := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxBenchBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "# provisional"):
			b.provisional = true
		case line == "FAIL" || strings.HasPrefix(line, "FAIL\t") || strings.HasPrefix(line, "--- FAIL"):
			return benchFile{}, errors.New("the benchmark failed")
		case strings.HasPrefix(line, "goos: "):
			if err := setOnce(&b.goos, strings.TrimPrefix(line, "goos: ")); err != nil {
				return benchFile{}, err
			}
		case strings.HasPrefix(line, "goarch: "):
			if err := setOnce(&b.goarch, strings.TrimPrefix(line, "goarch: ")); err != nil {
				return benchFile{}, err
			}
		case line == benchName || strings.HasPrefix(line, benchName+"-") || strings.HasPrefix(line, benchName+" ") || strings.HasPrefix(line, benchName+"\t"):
			lines++
			stages, err := parseStages(strings.Fields(line))
			if err != nil {
				return benchFile{}, err
			}
			b.stages = stages
		}
	}
	switch {
	case sc.Err() != nil:
		return benchFile{}, errors.New("unreadable")
	case b.goos == "" || b.goarch == "":
		return benchFile{}, errors.New("no goos or goarch line")
	case lines != 1:
		return benchFile{}, fmt.Errorf("%d lines of %s, want 1", lines, benchName)
	}
	return b, nil
}

// setOnce sets *dst to v; a second, different value is an error.
func setOnce(dst *string, v string) error {
	if v == "" || (*dst != "" && *dst != v) {
		return errors.New("conflicting goos or goarch lines")
	}
	*dst = v
	return nil
}

// parseStages reads "NAME ITERATIONS (VALUE UNIT)..." and keeps the units
// ending in "-s".
func parseStages(f []string) (map[string]float64, error) {
	if len(f) < 2 || len(f)%2 != 0 {
		return nil, errors.New("malformed benchmark line")
	}
	if n, err := strconv.Atoi(f[1]); err != nil || n < 1 {
		return nil, errors.New("no iterations")
	}
	out := map[string]float64{}
	for i := 2; i < len(f); i += 2 {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("a metric is not a finite non-negative number")
		}
		stage, ok := strings.CutSuffix(f[i+1], "-s")
		if !ok {
			continue
		}
		if _, dup := out[stage]; dup || stage == "" {
			return nil, errors.New("a stage is empty or repeated")
		}
		out[stage] = v
	}
	if len(out) == 0 {
		return nil, errors.New("no stage metric")
	}
	return out, nil
}

// median returns the median wall time and the peak RSS of runs.
func median(runs []run) (time.Duration, int64) {
	walls := make([]time.Duration, 0, len(runs))
	var peak int64
	for _, r := range runs {
		walls = append(walls, r.wall)
		peak = max(peak, r.rss)
	}
	slices.Sort(walls)
	return walls[len(walls)/2], peak
}

// num formats a limit without trailing zeros.
func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// evaluate prints the report of one bench-scan run to w and returns the
// failures, each naming its case or stage; none means pass. platform is the
// GOOS/GOARCH of the machine that measured.
func evaluate(w io.Writer, p profile, platform string, m measured, cur, base benchFile) []string {
	var fails []string
	fail := func(format string, a ...any) { fails = append(fails, fmt.Sprintf(format, a...)) }
	pr := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }

	for _, c := range []struct {
		name  string
		runs  []run
		limit time.Duration
		rss   bool
	}{{"bench-10k", m.repo, p.repo, true}, {"bench-user", m.user, p.user, false}, {"--version", m.version, p.version, false}, {"bench-bomb", m.bomb, p.bomb, true}} {
		if len(c.runs) == 0 {
			fail("%s: no runs", c.name)
			continue
		}
		wall, peak := median(c.runs)
		line := fmt.Sprintf("%-12s median wall %.3f s (limit %s s)  peak RSS %.1f MB", c.name, wall.Seconds(), num(c.limit.Seconds()), float64(peak)/1e6)
		if c.rss {
			line += fmt.Sprintf(" (limit %s MB)", num(float64(p.rssBytes)/1e6))
		}
		pr("%s  runs %d", line, len(c.runs))
		if wall > c.limit {
			fail("%s: median wall %.3f s exceeds the limit %s s", c.name, wall.Seconds(), num(c.limit.Seconds()))
		}
		if c.rss && peak >= p.rssBytes {
			fail("%s: peak RSS %.1f MB reaches the limit %s MB", c.name, float64(peak)/1e6, num(float64(p.rssBytes)/1e6))
		}
	}

	for _, f := range []struct {
		what string
		b    benchFile
	}{{"benchmark output", cur}, {"baseline", base}} {
		if got := f.b.goos + "/" + f.b.goarch; got != platform {
			fail("the %s is for %s, not %s", f.what, got, platform)
		}
		if f.b.provisional {
			fail("the %s is provisional, not a measurement; regression is not assessed", f.what)
		}
	}

	known := map[string]bool{}
	for _, s := range m1Stages() {
		known[s.name] = true
		limit := s.seconds * p.stageFactor
		v, ok := cur.stages[s.name]
		if !ok {
			fail("stage %s: absent from the benchmark output", s.name)
			continue
		}
		line := fmt.Sprintf("stage %-13s median %.3f s (limit %s s)", s.name, v, num(limit))
		if f := budgetFail(s.name, v, limit); f != "" {
			fails = append(fails, f)
		}
		b, ok := base.stages[s.name]
		if !ok {
			fail("stage %s: absent from the baseline", s.name)
			pr("%s", line)
			continue
		}
		f, delta := regressionFail(s.name, v, b)
		pr("%s  baseline %.3f s  %+.1f %%", line, b, delta)
		if f != "" {
			fails = append(fails, f)
		}
	}
	known[engineStage] = true
	if f := driftFail(w, cur); f != "" {
		fails = append(fails, f)
	}
	for _, s := range sortedKeys(cur.stages) {
		if !known[s] {
			fail("stage %s: not in the budget of scan-engine.md §11.2", s)
		}
	}

	pr("M1 reference budgets (scan-engine.md §11.1, §11.2): bench-10k 5 s, bench-user 2 s, --version 0.1 s, RSS < 300 MB; %s", m1Line())
	for _, f := range fails {
		pr("FAIL %s", f)
	}
	verdict := "pass"
	if len(fails) > 0 {
		verdict = fmt.Sprintf("FAIL (%d)", len(fails))
	}
	pr("bench-scan (%s): %s", p.name, verdict)
	return fails
}

// driftFail prints the engine.Scan time against the timed stages walk to
// rules (report is assembled by the CLI, not by engine.Scan) and names stage
// engine when it is absent or exceeds them by more than the drift allowance.
func driftFail(w io.Writer, cur benchFile) string {
	eng, ok := cur.stages[engineStage]
	if !ok {
		return "stage " + engineStage + ": absent from the benchmark output"
	}
	var timed float64
	for _, s := range m1Stages() {
		if s.name != "report" {
			timed += cur.stages[s.name]
		}
	}
	limit := timed*driftFactor + driftSlack
	_, _ = fmt.Fprintf(w, "stage %-13s median %.3f s (timed stages walk to rules %.3f s, limit %.3f s)\n", engineStage, eng, timed, limit)
	if eng > limit {
		return fmt.Sprintf("stage %s: engine.Scan median %.3f s is more than %s × the timed stages walk to rules %.3f s + %s s: a step of the shipped scan is outside every stage",
			engineStage, eng, num(driftFactor), timed, num(driftSlack))
	}
	return ""
}

// budgetFail names stage when its median v exceeds limit; "" when within.
func budgetFail(stage string, v, limit float64) string {
	if v > limit {
		return fmt.Sprintf("stage %s: median %.3f s exceeds the limit %s s", stage, v, num(limit))
	}
	return ""
}

// regressionFail names stage when v is more than maxRegression per cent
// above the baseline b, and returns the slow-down in per cent. A baseline of
// zero cannot bound anything: it fails.
func regressionFail(stage string, v, b float64) (string, float64) {
	delta := math.Inf(1)
	if b > 0 {
		delta = (v - b) / b * 100
	}
	if delta > maxRegression+1e-9 {
		return fmt.Sprintf("stage %s: %.3f s is %.1f %% above the baseline %.3f s (more than %s %%)", stage, v, delta, b, num(maxRegression)), delta
	}
	return "", delta
}

// m1Line lists the M1 stage budgets.
func m1Line() string {
	parts := make([]string, 0, len(m1Stages()))
	for _, s := range m1Stages() {
		parts = append(parts, s.name+" "+num(s.seconds)+" s")
	}
	return strings.Join(parts, ", ")
}

func sortedKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
