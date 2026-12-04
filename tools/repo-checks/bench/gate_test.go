// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// benchOutput is go test -bench output for BenchmarkScan10k with the given
// stage medians in seconds, in the order walk, git-index, parse-model, rules,
// report.
func benchOutput(goos, goarch string, s ...float64) string {
	return fmt.Sprintf("goos: %s\ngoarch: %s\npkg: github.com/secruna/secruna/internal/scan/engine\n"+
		"BenchmarkScan10k-10   \t       5\t1234567 ns/op\t%g walk-s\t%g git-index-s\t%g parse-model-s\t%g rules-s\t%g report-s\nPASS\n",
		goos, goarch, s[0], s[1], s[2], s[3], s[4])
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
			m:    func(m *measured) { m.repo, m.user, m.version = nil, nil, nil },
			want: []string{"bench-10k: no runs", "bench-user: no runs", "--version: no runs"},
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
		"stage walk          median 0.400 s (limit 0.8 s)  baseline 0.400 s  +0.0 %",
		"stage git-index     median 0.050 s (limit 0.2 s)",
		"stage parse-model   median 1.000 s (limit 1.5 s)",
		"stage rules         median 0.500 s (limit 1 s)",
		"stage report        median 0.100 s (limit 0.3 s)",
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

// TestParseBench: the parser accepts go test -bench output and refuses what
// it cannot read; it never yields a stage it did not read.
func TestParseBench(t *testing.T) {
	t.Parallel()

	good := benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)
	got := mustParse(t, "# provisional: not a measurement\n"+good)
	want := benchFile{goos: "linux", goarch: "amd64", provisional: true, stages: map[string]float64{
		"walk": 0.4, "git-index": 0.05, "parse-model": 1.0, "rules": 0.5, "report": 0.1,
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

	got, err := measureRuns(t.Context(), []string{"/usr/bin/true"}, nil, 5)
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
	if _, err := measureRuns(t.Context(), []string{"/usr/bin/false"}, nil, 5); err == nil {
		t.Error("a failing run was measured")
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
// regression is not assessed, so it is no pass.
func TestRunAbsentBaseline(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	dir := t.TempDir()
	cur := dir + "/cur.txt"
	if err := os.WriteFile(cur, []byte(benchOutput("linux", "amd64", 0.4, 0.05, 1.0, 0.5, 0.1)), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--profile", "ci", "--binary", "/usr/bin/true", "--repo", dir, "--home", dir, "--bench", cur, "--baseline", dir + "/absent.txt"}
	if code := runMain(t.Context(), args, &stdout, &stderr); code != 1 {
		t.Errorf("exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "baseline") {
		t.Errorf("stderr does not name the baseline: %s", stderr.String())
	}
}
