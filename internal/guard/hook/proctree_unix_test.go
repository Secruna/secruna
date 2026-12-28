// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package hook

import (
	"context"
	"math"
	"os"
	"os/exec"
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

// TestSystemProcessTreeFeedsDetection: detection over real look-ups that find no
// client reads the full depth and ends interactive.
func TestSystemProcessTreeFeedsDetection(t *testing.T) {
	t.Parallel()

	tree := &countingTree{inner: ownTree{systemProcessTree()}}
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: t.TempDir(), ParentPID: os.Getpid(), Processes: tree}

	if got := DetectSession(t.Context(), in); got != interactive() {
		t.Errorf("DetectSession over the real tree = %+v, want interactive", got)
	}

	if tree.ok != maxAncestors {
		t.Errorf("signal 5 read %d processes, want %d", tree.ok, maxAncestors)
	}
}

// TestSystemProcessTreeFindsClient: a running process that shows the command
// line of a client is judged by its real arguments, and its parent is this
// process.
func TestSystemProcessTreeFindsClient(t *testing.T) {
	t.Parallel()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		args []string
		want Session
	}{
		"claude with print":    {[]string{"claude", "client-helper", "-p"}, unattended(SourceClientProcess)},
		"claude without print": {[]string{"claude", "client-helper", "--continue"}, interactive()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), self)
			cmd.Args = c.args

			stdin, err := cmd.StdinPipe() // the helper lives until it is closed
			if err != nil {
				t.Fatal(err)
			}

			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })

			// Start can return before the kernel shows the new arguments. More
			// than a pipe holds is written only once the helper runs and reads.
			if _, err := stdin.Write(make([]byte, 1<<20)); err != nil {
				t.Fatal(err)
			}

			args, parent, err := systemProcessTree().Process(t.Context(), cmd.Process.Pid)
			if err != nil || !slices.Equal(args, c.args) || parent != os.Getpid() {
				t.Errorf("Process(client) = %q, %d, %v; want %q, %d", args, parent, err, c.args, os.Getpid())
			}

			in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: t.TempDir(), ParentPID: cmd.Process.Pid, Processes: systemProcessTree()}
			if got := DetectSession(t.Context(), in); got != c.want {
				t.Errorf("DetectSession = %+v, want %+v", got, c.want)
			}
		})
	}
}

// ownTree makes every look-up a real one but names the test process as every
// parent. The real ancestors belong to whoever runs the tests: one can be an
// unattended client, be unreadable, or be missing (a container without init).
type ownTree struct{ ProcessTree }

func (tree ownTree) Process(ctx context.Context, pid int) ([]string, int, error) {
	args, _, err := tree.ProcessTree.Process(ctx, pid)

	return args, os.Getpid(), err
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
// process pays for it: a new tree, then three look-ups of a real process that
// find no client, which is its most expensive case
// (criterion 4: under 1 ms per operation on Linux CI). The benchmark fails when
// the mean cost per operation reaches the budget; it reads the clock only when
// it is run with -bench, never in the unit tests.
//
//	tools/go test ./internal/guard/hook -run '^$' -bench BenchmarkSignal5 -benchtime 2000x
func BenchmarkSignal5(b *testing.B) {
	const budget = time.Millisecond

	home, lookups := b.TempDir(), 0

	for b.Loop() {
		tree := &countingTree{inner: ownTree{systemProcessTree()}}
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
