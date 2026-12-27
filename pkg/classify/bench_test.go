// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// benchLimit is the time per Classify call of guard-classification §10 and
// C-R8. This gate checks the mean; NFR-3.1's p95 remains a separate follow-up.
const benchLimit = 5 * time.Millisecond

type benchInput struct{ name, cmd string }

// fill repeats unit to exactly n bytes.
func fill(unit string, n int) string {
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

// numbered repeats format with 0, 1, 2, … to exactly n bytes, so that no two
// words are the same.
func numbered(format string, n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, format, i)
	}
	return b.String()[:n]
}

// d7Inputs are the 32,000-character inputs of D7 that guard-classification
// §6.9 names: repeated "send ", "$(", "a|" and here-document openers.
func d7Inputs() []benchInput {
	return []benchInput{
		{"send", fill("send ", 32000)},
		{"substitution", fill("$(", 32000)},
		{"pipe", fill("a|", 32000)},
		{"heredoc", "cat" + fill(" <<E", 31997)},
	}
}

// n5Inputs are 32,000-character inputs for N5, quadratic matching: words that
// the matcher of the v1 classifier scanned again for every position (wrappers,
// shells, substitutions, quotes, global options before a sub-command).
func n5Inputs() []benchInput {
	return []benchInput{
		{"wrappers", fill("sudo ", 32000)},
		{"shells", fill("sh -c ", 32000)},
		{"backticks", fill("`", 32000)},
		{"quotes", fill(`'a'"b"`, 32000)},
		{"global-options", "git " + fill("-c a=b ", 31991) + " push"},
	}
}

// kib64Inputs are commands of exactly MaxInputBytes bytes, the largest input
// that is classified whole (§6.1). one-word and segments bound the parse and
// the MaxSegments limit only (segments stops at the limit, unknown); the
// other cases repeat thousands of words, redirections or expansions, which
// are matched against the table, recorded as paths or walked in the tree.
func kib64Inputs() []benchInput {
	return []benchInput{
		{"one-word", "echo " + fill("a", MaxInputBytes-5)},
		{"arguments", "git push " + fill("a ", MaxInputBytes-9)},
		{"options", "curl " + fill("-H x ", MaxInputBytes-5)},
		{"segments", fill("git push; ", MaxInputBytes)},
		{"paths", "cat " + fill("./a ", MaxInputBytes-4)}, // one PathRef per word, repeats included, takes about 10 ms
		{"copies", "cp " + fill("a b ", MaxInputBytes-3)},
		{"files", "git add " + fill("f ", MaxInputBytes-8)},
		{"option-paths", "rm " + fill("-rf x ", MaxInputBytes-3)},
		{"redirections", "echo " + fill(">a ", MaxInputBytes-5)},
		{"variables", "echo " + fill("$a ", MaxInputBytes-5)},
		{"substitutions", "echo " + fill("$(b) ", MaxInputBytes-5)},
		{"assigned-substitutions", fill("a=$(b) ", MaxInputBytes)},
		{"distinct-urls", "curl " + numbered("http://a%d.b/ ", MaxInputBytes-5)},
	}
}

// overLimit times all n calls, including runtime pauses, and rejects a mean
// above benchLimit. Run benchmarks on a quiet reference machine: this measures
// wall time, not CPU time, and does not discard slow calls as machine load.
// elapsed is injected so the negative control needs no real clock or sleeps.
func overLimit(n int, elapsed func() time.Duration, classify func()) (time.Duration, error) {
	if n <= 0 {
		return 0, fmt.Errorf("benchmark needs at least one call")
	}
	start := elapsed()
	for range n {
		classify()
	}
	mean := (elapsed() - start) / time.Duration(n)
	if mean > benchLimit {
		return mean, fmt.Errorf("mean of %d calls took %v, the limit is %v", n, mean, benchLimit)
	}
	return mean, nil
}

// benchCalls is the number of calls the assertion times in every round of a
// benchmark, whatever b.N is (the first round has b.N = 1).
const benchCalls = 40

// benchClassify benchmarks Classify on each input in scope SX and fails the
// benchmark when the mean exceeds benchLimit (§10: a hard assertion). Both
// the fixed sample and the b.N calls that produce ns/op are checked, so runtime
// pauses during either measurement contribute to the asserted means.
func benchClassify(b *testing.B, inputs []benchInput) {
	b.Helper()
	tab := builtinTable(b)
	sc := Scope{Roots: []string{"/work/repo"}, Home: "/home/u"}
	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			b.ResetTimer()
			mean, err := overLimit(benchCalls, b.Elapsed, func() { Classify(in.cmd, sc, tab) })
			if err != nil {
				b.Fatalf("%d bytes: %v", len(in.cmd), err)
			}
			b.ResetTimer() // ns/op is the time of the b.N calls below
			if _, err := overLimit(b.N, b.Elapsed, func() { Classify(in.cmd, sc, tab) }); err != nil {
				b.Fatalf("%d bytes: %v", len(in.cmd), err)
			}
			b.ReportMetric(float64(mean.Nanoseconds()), "sample-mean-ns/op") // after the reset, which drops metrics
		})
	}
}

// BenchmarkD7 times the 32,000-character D7 inputs (C-R8, NFR-3.1).
func BenchmarkD7(b *testing.B) { benchClassify(b, d7Inputs()) }

// BenchmarkN5 times the 32,000-character N5 inputs (C-R8, NFR-3.1).
func BenchmarkN5(b *testing.B) { benchClassify(b, n5Inputs()) }

// Benchmark64KiB times commands of 64 KiB (C-R8, NFR-3.1).
func Benchmark64KiB(b *testing.B) { benchClassify(b, kib64Inputs()) }

// TestBenchmarkLimitCatchesSlowClassifier is the negative control of the
// benchmarks: a simulated slow classifier must fail even with a fast call
// among slow ones. The stopwatch is simulated, so no clock is read.
func TestBenchmarkLimitCatchesSlowClassifier(t *testing.T) {
	t.Parallel()
	ms := time.Millisecond
	mostlySlow := make([]time.Duration, benchCalls)
	for i := range mostlySlow {
		mostlySlow[i] = 6 * ms
	}
	mostlySlow[benchCalls/2] = 3 * ms
	for _, c := range []struct {
		name  string
		calls []time.Duration
		mean  time.Duration
		fail  bool
	}{
		{"all-slow", []time.Duration{6 * ms, 6 * ms, 6 * ms}, 6 * ms, true},
		{"varying-slow", []time.Duration{9 * ms, 6 * ms, 7 * ms, 6 * ms}, 7 * ms, true},
		{"all-fast", []time.Duration{4 * ms, 4 * ms}, 4 * ms, false},
		{"at-limit", []time.Duration{benchLimit}, benchLimit, false},
		{"above-limit", []time.Duration{benchLimit + 1}, benchLimit + 1, true},
		{"fast-among-slow", []time.Duration{20 * ms, 3 * ms, 10 * ms}, 11 * ms, true},
		{"39-of-40-slow", mostlySlow, 5925 * time.Microsecond, true},
		{"slow-first", []time.Duration{10 * ms, 2 * ms}, 6 * ms, true},
		{"slow-last", []time.Duration{2 * ms, 10 * ms}, 6 * ms, true},
		{"mean-within-limit", []time.Duration{6 * ms, 2 * ms}, 4 * ms, false},
		{"no-calls", nil, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var now time.Duration
			i := 0
			mean, err := overLimit(len(c.calls), func() time.Duration { return now }, func() { now += c.calls[i]; i++ })
			if (err != nil) != c.fail || mean != c.mean || i != len(c.calls) {
				t.Errorf("mean %v, error %v, calls %d; want %v, failure %v, calls %d", mean, err, i, c.mean, c.fail, len(c.calls))
			}
		})
	}
	for _, set := range [][]benchInput{d7Inputs(), n5Inputs()} {
		for _, in := range set {
			if len(in.cmd) != 32000 {
				t.Errorf("%s: %d bytes, want 32000", in.name, len(in.cmd))
			}
		}
	}
	for _, in := range kib64Inputs() {
		if len(in.cmd) != MaxInputBytes {
			t.Errorf("%s: %d bytes, want %d", in.name, len(in.cmd), MaxInputBytes)
		}
	}
}
