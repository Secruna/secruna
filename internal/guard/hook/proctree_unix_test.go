// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package hook

import (
	"context"
	"math"
	"os"
	"slices"
	"testing"
	"time"
)

// TestSystemProcessTreeReadsThisProcess: the real process tree returns, for
// the test process itself, the argument vector the runtime holds and the parent
// the kernel reports.
func TestSystemProcessTreeReadsThisProcess(t *testing.T) {
	t.Parallel()

	args, parent, err := systemProcessTree().Process(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Process(self): %v", err)
	}

	if !slices.Equal(args, os.Args) {
		t.Errorf("args = %q, want os.Args %q", args, os.Args)
	}

	if parent != os.Getppid() {
		t.Errorf("parent = %d, want %d", parent, os.Getppid())
	}
}

// TestSystemProcessTreeRefusesWhatIsNotAProcess: a pid that cannot exist is an
// error, never an empty process.
func TestSystemProcessTreeRefusesWhatIsNotAProcess(t *testing.T) {
	t.Parallel()

	for _, pid := range []int{0, -1, math.MaxInt32} {
		if args, parent, err := systemProcessTree().Process(t.Context(), pid); err == nil {
			t.Errorf("Process(%d) = %q, %d, nil; want an error", pid, args, parent)
		}
	}
}

// TestSystemProcessTreeFeedsDetection: detection over the real tree, started at
// the test process, ends without a client and without a failure. Executable
// names are neutralized so a client running the tests cannot supply signal 5.
func TestSystemProcessTreeFeedsDetection(t *testing.T) {
	t.Parallel()

	tree := &countingTree{inner: nonClientTree{systemProcessTree()}}
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: t.TempDir(), ParentPID: os.Getpid(), Processes: tree}

	if got := DetectSession(t.Context(), in); got != interactive() {
		t.Errorf("DetectSession over the real tree = %+v, want interactive", got)
	}

	if tree.ok == 0 {
		t.Error("no look-up of the real tree succeeded; the walk did not read this process")
	}
}

// nonClientTree keeps the real reads and parent links but neutralizes executable
// names: the test runner may itself be an unattended client. This also makes the
// benchmark walk all three ancestors instead of exiting at the first client.
type nonClientTree struct{ ProcessTree }

func (tree nonClientTree) Process(ctx context.Context, pid int) ([]string, int, error) {
	args, parent, err := tree.ProcessTree.Process(ctx, pid)
	if len(args) > 0 {
		args[0] = "hook-test-process"
	}

	return args, parent, err
}

// countingTree wraps a tree and counts the look-ups that succeeded.
type countingTree struct {
	inner ProcessTree
	ok    int
}

func (c *countingTree) Process(ctx context.Context, pid int) ([]string, int, error) {
	args, parent, err := c.inner.Process(ctx, pid)
	if err == nil {
		c.ok++
	}

	return args, parent, err
}

// BenchmarkSignal5 measures signal 5 on the real process tree as one hook
// process pays for it: a new tree, then the walk from the test process over up
// to three ancestors that finds no client, which is its most expensive case
// (criterion 4: under 1 ms per operation on Linux CI). The benchmark fails when
// the mean cost per operation reaches the budget; it reads the clock only when
// it is run with -bench, never in the unit tests.
//
//	tools/go test ./internal/guard/hook -run '^$' -bench BenchmarkSignal5 -benchtime 2000x
func BenchmarkSignal5(b *testing.B) {
	const budget = time.Millisecond

	home, lookups := b.TempDir(), 0

	for b.Loop() {
		tree := &countingTree{inner: nonClientTree{systemProcessTree()}}
		in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: home, ParentPID: os.Getpid(), Processes: tree}

		if got := DetectSession(b.Context(), in); got != interactive() {
			b.Fatalf("DetectSession = %+v, want interactive", got)
		}

		if tree.ok != maxAncestors {
			b.Fatalf("signal 5 read %d processes, want %d for a full-walk measurement", tree.ok, maxAncestors)
		}

		lookups += tree.ok
	}

	b.ReportMetric(float64(lookups)/float64(b.N), "lookups/op")

	if perOp := b.Elapsed() / time.Duration(b.N); perOp >= budget {
		b.Fatalf("signal 5 costs %v per operation, want under %v (criterion 4)", perOp, budget)
	}
}
