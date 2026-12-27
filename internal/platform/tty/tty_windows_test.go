// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestToolhelpTreeReadsThisProcess (guard-runtime §16, §12.5): the Windows process tree
// (CreateToolhelp32Snapshot) names the executable of this test process, followed by the
// arguments of its command line, and its parent.
func TestToolhelpTreeReadsThisProcess(t *testing.T) {
	args, parent, err := systemTree().Process(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Process(self): %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if len(args) == 0 || !strings.EqualFold(args[0], filepath.Base(exe)) {
		t.Fatalf("args %q, want the executable %q first", args, filepath.Base(exe))
	}
	if diff := cmp.Diff(os.Args[1:], args[1:]); diff != "" {
		t.Errorf("arguments (-want +got):\n%s", diff)
	}
	if parent != os.Getppid() {
		t.Errorf("parent %d, want %d", parent, os.Getppid())
	}
}

// TestToolhelpTreeRefusesUnknown: a process id that is not running, or not a process id, is an
// error, so that Check refuses (fail closed).
func TestToolhelpTreeRefusesUnknown(t *testing.T) {
	for _, pid := range []int{-1, 0, 0x7ffffff0} {
		if args, _, err := systemTree().Process(t.Context(), pid); err == nil {
			t.Errorf("Process(%d) = %q, want an error", pid, args)
		}
	}
}

// TestHelperBlocks is the child process of TestToolhelpTreeSeesHookArguments: it waits until
// its standard input is closed. In a normal run it returns at once.
func TestHelperBlocks(_ *testing.T) {
	if os.Getenv("SECRUNA_TTY_HELPER") != "1" {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestToolhelpTreeSeesHookArguments: the caller check matches on command-line arguments
// ("guard hook" under any program name), so the Windows tree must return them for another
// process, not only its executable name.
func TestToolhelpTreeSeesHookArguments(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperBlocks$", "--", "guard", "hook") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(), "SECRUNA_TTY_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()

	args, parent, err := systemTree().Process(t.Context(), cmd.Process.Pid)
	if err != nil {
		t.Fatalf("Process(child): %v", err)
	}
	if !agentProcess(args) {
		t.Errorf("args %q are not recognised as a Guard hook", args)
	}
	if parent != os.Getpid() {
		t.Errorf("parent %d, want %d", parent, os.Getpid())
	}
}

// TestParentLink: Windows does not re-parent an orphan, so a parent id that is no longer
// running, or that now names a process started after the child (a reused id), ends the walk
// as the root of the tree does; a live, older parent is followed, and so is one whose start
// time cannot be read.
func TestParentLink(t *testing.T) {
	starts := map[uint32]int64{10: 100, 20: 50, 30: 200}
	start := func(pid uint32) (int64, error) {
		if s, ok := starts[pid]; ok {
			return s, nil
		}
		return 0, errors.New("access denied")
	}
	live := func(pid uint32) bool { return pid != 99 }
	for _, tc := range []struct {
		name        string
		child, ppid uint32
		want        int
	}{
		{"older parent", 10, 20, 20},
		{"parent exited", 10, 99, 0},
		{"parent id reused", 10, 30, 0},
		{"parent start unreadable", 10, 40, 40},
		{"child start unreadable", 40, 30, 30},
		{"no parent", 10, 0, 0},
	} {
		if got := parentLink(tc.child, tc.ppid, live, start); got != tc.want {
			t.Errorf("%s: parentLink(%d, %d) = %d, want %d", tc.name, tc.child, tc.ppid, got, tc.want)
		}
	}
}
