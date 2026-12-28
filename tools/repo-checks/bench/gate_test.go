// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// benchOutput is go test -bench output for BenchmarkScan10k with the given
// stage medians in seconds, in the order walk, git-index, parse-model, rules,
// report and, optionally, engine. Without an engine value, engine.Scan takes
// as long as the timed stages walk to rules.
func benchOutput(goos, goarch string, s ...float64) string {
	engine := math.Round((s[0]+s[1]+s[2]+s[3])*1000) / 1000
	if len(s) > 5 {
		engine = s[5]
	}
	return fmt.Sprintf("goos: %s\ngoarch: %s\npkg: github.com/secruna/secruna/internal/scan/engine\n"+
		"BenchmarkScan10k-10   \t       5\t1234567 ns/op\t%g walk-s\t%g git-index-s\t%g parse-model-s\t%g rules-s\t%g report-s\t%g engine-s\nPASS\n",
		goos, goarch, s[0], s[1], s[2], s[3], s[4], engine)
}

func mustParse(t *testing.T, s string) benchFile {
	t.Helper()
	b, err := parseBench([]byte(s))
	if err != nil {
		t.Fatalf("parseBench: %v", err)
	}
	return b
}

// runs is n runs of the given wall time and peak RSS.
func runs(n int, wall time.Duration, rss int64) []run {
	out := make([]run, n)
	for i := range out {
		out[i] = run{wall: wall, rss: rss}
	}
	return out
}

func fastMeasured() measured {
	return measured{
		repo:    append(runs(4, 3*time.Second, 120e6), run{wall: 9 * time.Second, rss: 150e6}),
		user:    runs(5, 300*time.Millisecond, 40e6),
		version: runs(5, 10*time.Millisecond, 8e6),
		bomb:    runs(5, 500*time.Millisecond, 70e6),
	}
}

// TestEvaluate: the gate fails on each budget of NFR-1.1 and NFR-0.16, on
// each per-stage budget of scan-engine.md §11.2 (twice the M1 figure on CI),
// and on a stage more than 20 % slower than the stored baseline (NFR-0.5);
// every failure names what failed.
func TestEvaluate(t *testing.T) {
	t.Parallel()

	base := benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)
	for _, tc := range []struct {
		name    string
		m       func(*measured)
		current string
		want    []string
	}{
		{name: "within every budget", current: base},
		{name: "exactly 20 % slower is not a regression", current: benchOutput("linux", "amd64", 0.48, 0.06, 1.2, 0.6, 0.12)},
		{
			name: "slept walk", current: benchOutput("linux", "amd64", 2.4, 0.05, 1.0, 0.5, 0.1),
			want: []string{
				"stage walk: median 2.400 s exceeds the limit 1.6 s",
				"stage walk: 2.400 s is 500.0 % above the baseline 0.400 s (more than 20 %)",
			},
		},
		{
			name: "25 % regression in rules", current: benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.625, 0.1),
			want: []string{"stage rules: 0.625 s is 25.0 % above the baseline 0.500 s (more than 20 %)"},
		},
		{
			name: "every stage over the CI budget", current: benchOutput("linux", "amd64", 1.7, 0.5, 3.1, 2.1, 0.7),
			want: []string{
				"stage walk: median 1.700 s exceeds the limit 1.6 s",
				"stage walk: 1.700 s is 325.0 % above the baseline 0.400 s (more than 20 %)",
				"stage git-index: median 0.500 s exceeds the limit 0.4 s",
				"stage git-index: 0.500 s is 900.0 % above the baseline 0.050 s (more than 20 %)",
				"stage parse-model: median 3.100 s exceeds the limit 3 s",
				"stage parse-model: 3.100 s is 210.0 % above the baseline 1.000 s (more than 20 %)",
				"stage rules: median 2.100 s exceeds the limit 2 s",
				"stage rules: 2.100 s is 320.0 % above the baseline 0.500 s (more than 20 %)",
				"stage report: median 0.700 s exceeds the limit 0.6 s",
				"stage report: 0.700 s is 600.0 % above the baseline 0.100 s (more than 20 %)",
			},
		},
		{
			name: "repository scan median over 10 s", current: base,
			m:    func(m *measured) { m.repo = runs(5, 10*time.Second+time.Millisecond, 100e6) },
			want: []string{"bench-10k: median wall 10.001 s exceeds the limit 10 s"},
		},
		{
			name: "peak RSS reaches 300 MB", current: base,
			m:    func(m *measured) { m.repo[2].rss = 300e6 },
			want: []string{"bench-10k: peak RSS 300.0 MB reaches the limit 300 MB"},
		},
		{
			name: "peak RSS of the parser bombs reaches 300 MB (SEC-12)", current: base,
			m:    func(m *measured) { m.bomb[4].rss = 300e6 },
			want: []string{"bench-bomb: peak RSS 300.0 MB reaches the limit 300 MB"},
		},
		{
			name: "parser bombs over 10 s", current: base,
			m:    func(m *measured) { m.bomb = runs(5, 10*time.Second+time.Millisecond, 1) },
			want: []string{"bench-bomb: median wall 10.001 s exceeds the limit 10 s"},
		},
		{
			name: "user scope over 2 s", current: base,
			m:    func(m *measured) { m.user = runs(5, 2001*time.Millisecond, 1) },
			want: []string{"bench-user: median wall 2.001 s exceeds the limit 2 s"},
		},
		{
			name: "--version over 100 ms", current: base,
			m:    func(m *measured) { m.version = runs(5, 101*time.Millisecond, 1) },
			want: []string{"--version: median wall 0.101 s exceeds the limit 0.1 s"},
		},
		{
			name: "no runs is not a pass", current: base,
			m:    func(m *measured) { m.repo, m.user, m.version, m.bomb = nil, nil, nil, nil },
			want: []string{"bench-10k: no runs", "bench-user: no runs", "--version: no runs", "bench-bomb: no runs"},
		},
		{
			name: "a stage absent from the output", current: strings.Replace(base, "\t0.1 report-s", "", 1),
			want: []string{"stage report: absent from the benchmark output"},
		},
		{
			name: "an unknown stage", current: strings.Replace(base, "report-s", "report-s\t0.2 extra-s", 1),
			want: []string{"stage extra: not in the budget of scan-engine.md §11.2"},
		},
		{
			name: "engine.Scan just within the timed stages", current: benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1, 2.5375),
		},
		{
			name: "engine.Scan well above the timed stages (a step outside every stage)", current: benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1, 2.6),
			want: []string{"stage engine: engine.Scan median 2.600 s is more than 1.25 × the timed stages walk to rules 1.950 s + 0.1 s: a step of the shipped scan is outside every stage"},
		},
		{
			name: "engine.Scan absent from the output", current: strings.Replace(base, "\t1.95 engine-s", "", 1),
			want: []string{"stage engine: absent from the benchmark output"},
		},
		{
			name: "output of another platform", current: benchOutput("darwin", "arm64", 0.4, 0.05, 1.0, 0.5, 0.1),
			want: []string{"the benchmark output is for darwin/arm64, not linux/amd64"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := fastMeasured()
			if tc.m != nil {
				tc.m(&m)
			}
			var out bytes.Buffer
			got := evaluate(&out, profiles()["ci"], "linux/amd64", m, mustParse(t, tc.current), mustParse(t, base))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("failures (-want +got):\n%s\noutput:\n%s", diff, out.String())
			}
		})
	}
}

// TestEvaluateBaseline: the regression gate fails closed on a baseline of
// another platform and on a stage the baseline does not have.
func TestEvaluateBaseline(t *testing.T) {
	t.Parallel()

	cur := mustParse(t, benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1))
	for _, tc := range []struct {
		name, base string
		want       []string
	}{
		{"other platform", benchOutput("darwin", "arm64", 0.4, 0.05, 1.0, 0.5, 0.1), []string{"the baseline is for darwin/arm64, not linux/amd64"}},
		{"stage absent", strings.Replace(benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1), "\t0.05 git-index-s", "", 1), []string{"stage git-index: absent from the baseline"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := evaluate(&bytes.Buffer{}, profiles()["ci"], "linux/amd64", fastMeasured(), cur, mustParse(t, tc.base))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("failures (-want +got):\n%s", diff)
			}
		})
	}
}

// TestEvaluatePrints: the report shows the median wall time, the peak RSS and
// every stage with its limit; the m1 profile shows the M1 reference budgets
// of scan-engine.md §11.1 and §11.2.
func TestEvaluatePrints(t *testing.T) {
	t.Parallel()

	cur := mustParse(t, benchOutput("darwin", "arm64", 0.4, 0.05, 1.0, 0.5, 0.1))
	var out bytes.Buffer
	if got := evaluate(&out, profiles()["m1"], "darwin/arm64", fastMeasured(), cur, cur); len(got) != 0 {
		t.Fatalf("failures: %v", got)
	}
	for _, want := range []string{
		"bench-10k    median wall 3.000 s (limit 5 s)  peak RSS 150.0 MB (limit 300 MB)",
		"bench-user   median wall 0.300 s (limit 2 s)",
		"--version    median wall 0.010 s (limit 0.1 s)",
		"bench-bomb   median wall 0.500 s (limit 10 s)  peak RSS 70.0 MB (limit 300 MB)",
		"stage walk          median 0.400 s (limit 0.8 s)  baseline 0.400 s  +0.0 %",
		"stage git-index     median 0.050 s (limit 0.2 s)",
		"stage parse-model   median 1.000 s (limit 1.5 s)",
		"stage rules         median 0.500 s (limit 1 s)",
		"stage report        median 0.100 s (limit 0.3 s)",
		"stage engine        median 1.950 s (timed stages walk to rules 1.950 s, limit 2.538 s)",
		"bench-scan (m1): pass",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

// TestEvaluateProvisional rejects placeholders even when all timings are fast.
func TestEvaluateProvisional(t *testing.T) {
	t.Parallel()

	for _, profileName := range []string{"ci", "m1"} {
		for _, source := range []string{"baseline", "benchmark output"} {
			t.Run(profileName+"/"+source, func(t *testing.T) {
				t.Parallel()

				data := benchOutput("linux", "amd64", 0.4, 0.05, 1, 0.5, 0.1)
				cur, base := mustParse(t, data), mustParse(t, data)
				placeholder := mustParse(t, "# provisional: not a measurement\n"+data)
				if source == "baseline" {
					base = placeholder
				} else {
					cur = placeholder
				}
				var out bytes.Buffer
				got := evaluate(&out, profiles()[profileName], "linux/amd64", fastMeasured(), cur, base)
				want := []string{"the " + source + " is provisional, not a measurement; regression is not assessed"}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("failures (-want +got):\n%s\noutput:\n%s", diff, out.String())
				}
				for _, line := range []string{"FAIL " + want[0], "bench-10k    median wall", "stage walk", "M1 reference budgets"} {
					if !strings.Contains(out.String(), line) {
						t.Errorf("output lacks %q:\n%s", line, out.String())
					}
				}
				if strings.Contains(out.String(), "): pass") {
					t.Errorf("placeholder produced a pass:\n%s", out.String())
				}
			})
		}
	}
}

// TestRegressionBelowBudgets isolates the regression comparison from the
// absolute limits. These synthetic timings do not establish a runner baseline.
func TestRegressionBelowBudgets(t *testing.T) {
	t.Parallel()

	for _, stage := range m1Stages() {
		t.Run(stage.name, func(t *testing.T) {
			t.Parallel()

			data := benchOutput("linux", "amd64", 0.4, 0.05, 1, 0.5, 0.1)
			cur, base := mustParse(t, data), mustParse(t, data)
			cur.stages[stage.name] *= 1.25
			if cur.stages[stage.name] >= stage.seconds {
				t.Fatal("negative control must remain below both M1 and CI budgets")
			}
			got := evaluate(&bytes.Buffer{}, profiles()["ci"], "linux/amd64", fastMeasured(), cur, base)
			want := []string{fmt.Sprintf("stage %s: %.3f s is 25.0 %% above the baseline %.3f s (more than 20 %%)",
				stage.name, cur.stages[stage.name], base.stages[stage.name])}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("failures (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStoredBaselineNegativeControl: the stored linux/amd64 baseline parses,
// and a run 25 % slower than it in every stage fails the regression gate for
// every stage.
func TestStoredBaselineNegativeControl(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../bench/scan-linux-amd64.txt")
	if err != nil {
		t.Fatal(err)
	}
	base, err := parseBench(data)
	if err != nil {
		t.Fatalf("the stored baseline does not parse: %v", err)
	}
	if base.goos != "linux" || base.goarch != "amd64" {
		t.Fatalf("the stored baseline is for %s/%s", base.goos, base.goarch)
	}
	if base.provisional {
		cur := mustParse(t, benchOutput("linux", "amd64", 0.4, 0.05, 1, 0.5, 0.1))
		got := evaluate(&bytes.Buffer{}, profiles()["ci"], "linux/amd64", fastMeasured(), cur, base)
		want := []string{"the baseline is provisional, not a measurement; regression is not assessed"}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("placeholder failures (-want +got):\n%s", diff)
		}
	}

	slow := benchFile{goos: "linux", goarch: "amd64", stages: map[string]float64{}}
	for k, v := range base.stages {
		slow.stages[k] = v * 1.25
	}
	got := evaluate(&bytes.Buffer{}, profiles()["ci"], "linux/amd64", fastMeasured(), slow, base)
	var regressions []string
	for _, f := range got {
		if strings.Contains(f, "above the baseline") {
			regressions = append(regressions, f[:strings.Index(f, ":")])
		}
	}
	want := []string{"stage walk", "stage git-index", "stage parse-model", "stage rules", "stage report"}
	if diff := cmp.Diff(want, regressions); diff != "" {
		t.Errorf("stages failed for regression (-want +got):\n%s\nall failures: %v", diff, got)
	}
}

// TestStoredLinuxBaselineIsMeasured: the stored linux/amd64 baseline is a
// measurement of the reference runner, not a placeholder. It carries every
// stage and the engine figure, each stage lies within its CI budget, and a run
// that equals it passes the stage, regression and drift checks of bench-scan.
func TestStoredLinuxBaselineIsMeasured(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../bench/scan-linux-amd64.txt")
	if err != nil {
		t.Fatal(err)
	}
	base, err := parseBench(data)
	if err != nil {
		t.Fatalf("the stored baseline does not parse: %v", err)
	}
	if base.provisional {
		t.Fatal("the stored linux/amd64 baseline is still provisional, not a measurement")
	}
	if base.goos != "linux" || base.goarch != "amd64" {
		t.Fatalf("the stored baseline is for %s/%s", base.goos, base.goarch)
	}
	ci := profiles()["ci"]
	for _, s := range m1Stages() {
		v, ok := base.stages[s.name]
		if !ok || v <= 0 {
			t.Errorf("stage %s: absent or zero in the stored baseline", s.name)
			continue
		}
		if limit := s.seconds * ci.stageFactor; v > limit {
			t.Errorf("stage %s: %.4f s above its CI budget %.1f s", s.name, v, limit)
		}
	}
	if v, ok := base.stages[engineStage]; !ok || v <= 0 {
		t.Errorf("stage %s: absent or zero in the stored baseline", engineStage)
	}
	var out bytes.Buffer
	if got := evaluate(&out, ci, "linux/amd64", fastMeasured(), base, base); len(got) != 0 {
		t.Errorf("a run equal to the stored baseline fails: %v\n%s", got, out.String())
	}
}

// TestParseBench: the parser accepts go test -bench output and refuses what
// it cannot read; it never yields a stage it did not read.
func TestParseBench(t *testing.T) {
	t.Parallel()

	good := benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)
	got := mustParse(t, "# provisional: not a measurement\n"+good)
	want := benchFile{goos: "linux", goarch: "amd64", provisional: true, stages: map[string]float64{
		"walk": 0.4, "git-index": 0.05, "parse-model": 1.0, "rules": 0.5, "report": 0.1, "engine": 1.95,
	}}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(benchFile{})); diff != "" {
		t.Errorf("parse (-want +got):\n%s", diff)
	}

	for name, in := range map[string]string{
		"empty":            "",
		"no benchmark":     "goos: linux\ngoarch: amd64\nPASS\n",
		"no goos":          strings.Replace(good, "goos: linux\n", "", 1),
		"no goarch":        strings.Replace(good, "goarch: amd64\n", "", 1),
		"two lines":        good + "BenchmarkScan10k-10 5 1 ns/op 0.1 walk-s\n",
		"NaN":              strings.Replace(good, "0.4 walk-s", "NaN walk-s", 1),
		"negative":         strings.Replace(good, "0.4 walk-s", "-0.4 walk-s", 1),
		"infinite":         strings.Replace(good, "0.4 walk-s", "+Inf walk-s", 1),
		"duplicate stage":  strings.Replace(good, "0.05 git-index-s", "0.05 walk-s", 1),
		"odd fields":       strings.Replace(good, "\t0.1 report-s", "\t0.1", 1),
		"no stage":         "goos: linux\ngoarch: amd64\nBenchmarkScan10k-10 5 1 ns/op\n",
		"not a number":     strings.Replace(good, "0.4 walk-s", "fast walk-s", 1),
		"too large":        good + strings.Repeat("x", maxBenchBytes),
		"zero iterations":  strings.Replace(good, "       5\t", "       0\t", 1),
		"benchmark failed": strings.Replace(good, "PASS", "FAIL", 1),
	} {
		if _, err := parseBench([]byte(in)); err == nil {
			t.Errorf("%s: parseBench accepted the input", name)
		}
	}
}

// TestMeasure: every run is timed and its peak RSS read; a run that fails is
// an error, never a fast run.
func TestMeasure(t *testing.T) {
	t.Parallel()

	got, err := measureRuns(t.Context(), []string{"/usr/bin/true"}, nil, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("runs = %d, want 5", len(got))
	}
	for _, r := range got {
		if r.wall <= 0 || r.rss <= 0 {
			t.Errorf("run %+v has no wall time or RSS", r)
		}
	}
	if _, err := measureRuns(t.Context(), []string{"/usr/bin/false"}, nil, 5, nil); err == nil {
		t.Error("a failing run was measured")
	}

	// A run that exits 0 but whose report the check refuses is no run.
	check := func(b []byte) error { return checkReport(b, 3, benchRepoFiles) }
	if _, err := measureRuns(t.Context(), []string{"/bin/echo", report(true, 3, benchRepoFiles)}, nil, 2, check); err != nil {
		t.Errorf("a complete report was refused: %v", err)
	}
	if _, err := measureRuns(t.Context(), []string{"/bin/echo", report(false, 3, benchRepoFiles)}, nil, 2, check); err == nil ||
		!strings.Contains(err.Error(), "not complete") {
		t.Errorf("an incomplete scan was measured: %v", err)
	}
	if _, err := measureRuns(t.Context(), []string{"/usr/bin/true"}, nil, 1, check); err == nil {
		t.Error("a scan without a report was measured")
	}
}

// TestMeasureUnusableRun: a run that is cut off, prints too much or fails after
// good runs is an error that names it, whatever the check says; the child sees
// only the environment it is given.
func TestMeasureUnusableRun(t *testing.T) {
	t.Parallel()

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		argv []string
		want string
	}{
		{"cancelled", cancelled, []string{"/usr/bin/true"}, "run 1 did not exit 0"},
		{"no such binary", t.Context(), []string{t.TempDir() + "/absent"}, "run 1 did not exit 0"},
		{"report too large", t.Context(), []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero", maxReportBytes+1)}, "run 1: the report is larger than 64 MiB"},
		{"third run fails", t.Context(), []string{"/bin/sh", "-c", `echo x >>"$0"; test "$(wc -l <"$0")" -lt 3`, t.TempDir() + "/count"}, "run 3 did not exit 0"},
	} {
		got, err := measureRuns(tc.ctx, tc.argv, []string{"PATH=/usr/bin:/bin"}, 5, func([]byte) error { return nil })
		if err == nil || err.Error() != tc.want || got != nil {
			t.Errorf("%s: runs %v, error %v; want the error %q", tc.name, got, err, tc.want)
		}
	}

	var env string
	_, err := measureRuns(t.Context(), []string{"/usr/bin/env"}, []string{"HOME=/fixture"}, 1, func(b []byte) error {
		env = string(b)
		return nil
	})
	if err != nil || env != "HOME=/fixture\n" {
		t.Errorf("the child's environment is %q, %v; want HOME only", env, err)
	}
}

// report is the part of a JSON scan report that checkReport reads.
func report(complete bool, rules, files int) string {
	return fmt.Sprintf(`{"tool":{"rules_count":%d},"run":{"complete":%t,"files_examined":%d}}`, rules, complete, files)
}

// TestCheckReport: a scan report passes only when the run is complete, it
// loaded every built-in rule and it examined the expected files; anything
// absent or unreadable is refused (a fast scan that did nothing is no pass).
func TestCheckReport(t *testing.T) {
	t.Parallel()

	if err := checkReport([]byte(report(true, 46, 10000)), 46, 10000); err != nil {
		t.Errorf("complete bench-10k report refused: %v", err)
	}
	if err := checkReport([]byte(report(true, 46, 39)), 46, 0); err != nil {
		t.Errorf("complete bench-user report refused: %v", err)
	}
	for _, tc := range []struct {
		name, in  string
		wantFiles int
		want      string
	}{
		{"not JSON", "secruna 1.0", 0, "not JSON"},
		{"empty", "", 0, "not JSON"},
		{"incomplete", report(false, 46, 10000), 10000, "the scan is not complete"},
		{"complete absent", `{"tool":{"rules_count":46},"run":{"files_examined":10000}}`, 10000, "the scan is not complete"},
		{"a rule missing", report(true, 45, 10000), 10000, "did not load the 46 built-in rules"},
		{"rules_count absent", `{"run":{"complete":true,"files_examined":10000}}`, 10000, "did not load the 46 built-in rules"},
		{"part of the tree", report(true, 46, 9999), 10000, "examined 9999 files, not 10000"},
		{"no file", report(true, 46, 0), 0, "examined no file"},
		{"files_examined absent", `{"tool":{"rules_count":46},"run":{"complete":true}}`, 0, "examined no file"},
	} {
		err := checkReport([]byte(tc.in), 46, tc.wantFiles)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestRunUsage: a missing or unknown flag is a usage error (exit 2), not a pass.
func TestRunUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		nil,
		{"--profile", "fast", "--binary", "b", "--repo", "r", "--home", "h", "--bench", "x", "--baseline", "y"},
		{"--profile", "ci", "--repo", "r", "--home", "h", "--bench", "x", "--baseline", "y"},
		{"--profile", "ci", "--binary", "b", "--repo", "r", "--home", "h", "--bench", "x", "--baseline", "y", "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runMain(t.Context(), args, &stdout, &stderr); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
	}
}

// TestRunAbsentBaseline: an absent baseline fails the gate (exit 1): the
// regression is not assessed, so it is no pass. The benchmark output is of
// this machine and the fake binary reports complete scans and every bomb, so the five absent
// stages are the only failures; with the baseline present the same run passes.
func TestRunAbsentBaseline(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := dir + "/secruna"
	tree, err := writeBombs(t.TempDir(), testBombYAML)
	if err != nil {
		t.Fatal(err)
	}
	bombs := dir + "/bombs.json"
	if err := os.WriteFile(bombs, bombReport(t, len(all), tree.files, tree.reported, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
files=1
case " $* " in
*" scan %s "*) files=%d ;;
*" --scope repo "*) exec cat '%s' ;;
esac
printf '{"tool":{"rules_count":%d},"run":{"complete":true,"files_examined":%%d}}\n' "$files"
`, dir, benchRepoFiles, bombs, len(all))
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cur := dir + "/cur.txt"
	if err := os.WriteFile(cur, []byte(benchOutput(runtime.GOOS, runtime.GOARCH, 0.4, 0.05, 1.0, 0.5, 0.1)), 0o600); err != nil {
		t.Fatal(err)
	}
	args := func(baseline string) []string {
		return []string{"--profile", "ci", "--binary", bin, "--repo", dir, "--home", dir, "--bench", cur, "--baseline", baseline, "--bomb-yaml", testBombYAML}
	}

	var stdout, stderr bytes.Buffer
	if code := runMain(t.Context(), args(cur), &stdout, &stderr); code != 0 {
		t.Fatalf("with the baseline present: exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runMain(t.Context(), args(dir+"/absent.txt"), &stdout, &stderr); code != 1 {
		t.Errorf("exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "absent.txt: cannot be read; the regression is not assessed") {
		t.Errorf("stderr does not name the unread baseline: %s", stderr.String())
	}
	want := []string{"bench-scan (ci): FAIL (5)"}
	for _, s := range m1Stages() {
		want = append(want, "FAIL stage "+s.name+": absent from the baseline")
	}
	for _, line := range want {
		if !strings.Contains(stdout.String(), line) {
			t.Errorf("stdout lacks %q:\n%s", line, stdout.String())
		}
	}
}

// TestNegctl: the negative control passes only when the gate catches both
// sabotages on measured data: a slept walk fails the walk budget whatever the
// baseline, and a baseline 25 % faster than the run fails every stage for
// regression while the run against itself does not. Anything it cannot
// assess is a problem, never a pass.
func TestNegctl(t *testing.T) {
	t.Parallel()

	good := benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)
	slept := benchOutput("linux", "amd64", 2.4, 0.05, 1.0, 0.5, 0.1)
	for _, tc := range []struct {
		name, cur, slowed string
		factor            float64
		want              []string
		wantOut           []string
	}{
		{
			name:   "both sabotages caught",
			cur:    good,
			slowed: slept,
			factor: 1.25,
			wantOut: []string{
				"slowed run: stage walk: median 2.400 s exceeds the limit 1.6 s",
				"regression: stage rules: 0.500 s is 25.0 % above the baseline 0.400 s (more than 20 %)",
				"bench-scan negative control (ci): pass",
			},
		},
		{
			name: "the slowed run is not slow", cur: good, slowed: good, factor: 1.25,
			want: []string{"slowed run: stage walk did not fail its budget"},
		},
		{
			name: "slowed run is no slower than an already over-budget normal run", cur: slept, slowed: slept, factor: 1.25,
			want: []string{"slowed run: stage walk is not slower than the normal run"},
		},
		{
			name:   "normal run over budget still passes when slowed run is slower",
			cur:    benchOutput("linux", "amd64", 1.7, 0.05, 1.0, 0.5, 0.1),
			slowed: benchOutput("linux", "amd64", 3.7, 0.05, 1.0, 0.5, 0.1),
			factor: 1.25,
			wantOut: []string{
				"slowed run: stage walk: median 3.700 s exceeds the limit 1.6 s",
				"regression: stage walk: 1.700 s is 25.0 % above the baseline 1.360 s (more than 20 %)",
				"bench-scan negative control (ci): pass",
			},
		},
		{
			name: "a regression of 20 % is not caught by design", cur: good, slowed: slept, factor: 1.2,
			want: []string{
				"regression: stage walk did not fail against a baseline 1.2 times faster",
				"regression: stage git-index did not fail against a baseline 1.2 times faster",
				"regression: stage parse-model did not fail against a baseline 1.2 times faster",
				"regression: stage rules did not fail against a baseline 1.2 times faster",
				"regression: stage report did not fail against a baseline 1.2 times faster",
			},
		},
		{
			name: "a provisional run is no measurement", cur: "# provisional\n" + good, slowed: slept, factor: 1.25,
			want: []string{"the benchmark output is provisional, not a measurement"},
		},
		{
			name: "a provisional slowed run is no measurement", cur: good, slowed: "# provisional\n" + slept, factor: 1.25,
			want: []string{"the slowed benchmark output is provisional, not a measurement"},
		},
		{
			name: "another platform", cur: benchOutput("darwin", "arm64", 0.4, 0.05, 1.0, 0.5, 0.1), slowed: slept, factor: 1.25,
			want: []string{"the benchmark output is for darwin/arm64, not linux/amd64"},
		},
		{
			name: "a stage absent", cur: strings.Replace(good, "\t0.1 report-s", "", 1), slowed: slept, factor: 1.25,
			want: []string{"regression: stage report absent from the benchmark output"},
		},
		{
			name: "a stage of zero seconds", cur: strings.Replace(good, "\t0.1 report-s", "\t0 report-s", 1), slowed: slept, factor: 1.25,
			want: []string{"regression: stage report failed against itself"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			got := negctl(&out, profiles()["ci"], "linux/amd64", "walk", tc.factor, mustParse(t, tc.cur), mustParse(t, tc.slowed))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("problems (-want +got):\n%s\noutput:\n%s", diff, out.String())
			}
			if len(tc.want) == 0 {
				for _, line := range tc.wantOut {
					if !strings.Contains(out.String(), line) {
						t.Errorf("output lacks %q:\n%s", line, out.String())
					}
				}
			} else if strings.Contains(out.String(), "): pass") {
				t.Errorf("a failed control printed a pass:\n%s", out.String())
			}
		})
	}
}

// TestNegctlUnparseableDerived: when the derived baseline fails to parse,
// negctl reports the parse error and never prints synthetic +Inf % regression
// lines against a missing baseline.
func TestNegctlUnparseableDerived(t *testing.T) {
	t.Parallel()

	cur := benchFile{
		goos:   "",
		goarch: "amd64",
		stages: map[string]float64{"walk": 0.4, "git-index": 0.05, "parse-model": 1.0, "rules": 0.5, "report": 0.1},
	}
	slowed := mustParse(t, benchOutput("linux", "amd64", 2.4, 0.05, 1.0, 0.5, 0.1))
	var out bytes.Buffer
	got := negctl(&out, profiles()["ci"], "linux/amd64", "walk", 1.25, cur, slowed)
	if len(got) == 0 {
		t.Fatalf("expected problems, got pass:\n%s", out.String())
	}
	if strings.Contains(out.String(), "+Inf %") {
		t.Errorf("unparseable derived baseline printed synthetic +Inf %% regression:\n%s", out.String())
	}
	if strings.Contains(out.String(), "): pass") {
		t.Errorf("unparseable derived baseline printed pass:\n%s", out.String())
	}
}

// TestRunNegctl: the negctl command exits 0 only when both controls fail as
// they must, 1 when one does not, 2 on a usage error (a factor that is not a
// regression above 20 %, an unknown stage, a missing file flag).
func TestRunNegctl(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, data string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	goos, goarch, _ := strings.Cut(platformOf(), "/")
	good := write("good.txt", benchOutput(goos, goarch, 0.4, 0.05, 1.0, 0.5, 0.1))
	slept := write("slept.txt", benchOutput(goos, goarch, 2.4, 0.05, 1.0, 0.5, 0.1))
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"negctl", "--profile", "ci", "--bench", good, "--slowed", slept}, 0},
		{[]string{"negctl", "--profile", "m1", "--bench", good, "--slowed", slept, "--stage", "walk", "--factor", "1.25"}, 0},
		{[]string{"negctl", "--profile", "ci", "--bench", good, "--slowed", good}, 1},
		{[]string{"negctl", "--profile", "ci", "--bench", good, "--slowed", dir + "/absent.txt"}, 1},
		{[]string{"negctl", "--profile", "ci", "--bench", good, "--slowed", slept, "--factor", "1.2"}, 2},
		{[]string{"negctl", "--profile", "ci", "--bench", good, "--slowed", slept, "--stage", "lint"}, 2},
		{[]string{"negctl", "--profile", "ci", "--bench", good}, 2},
		{[]string{"negctl", "--profile", "fast", "--bench", good, "--slowed", slept}, 2},
	} {
		var stdout, stderr bytes.Buffer
		if code := runMain(t.Context(), tc.args, &stdout, &stderr); code != tc.want {
			t.Errorf("run(%q) = %d, want %d\nstdout:\n%s\nstderr:\n%s", tc.args, code, tc.want, stdout.String(), stderr.String())
		}
	}
}
