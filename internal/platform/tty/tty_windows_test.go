// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestWindowsConsoleHandles(t *testing.T) {
	for _, fail := range []string{"", "CONIN$", "CONOUT$"} {
		t.Run("open="+fail, func(t *testing.T) {
			var files []*os.File
			term, err := openConsole(func(name string, flag int, _ os.FileMode) (*os.File, error) {
				wantName, wantFlag := "CONIN$", os.O_RDWR
				if len(files) == 1 {
					wantName, wantFlag = "CONOUT$", os.O_RDWR
				}
				if name != wantName || flag != wantFlag {
					t.Fatalf("open %s with %d, want %s with %d", name, flag, wantName, wantFlag)
				}
				if name == fail {
					return nil, os.ErrPermission
				}
				path := filepath.Join(t.TempDir(), "console")
				if err := os.WriteFile(path, []byte("BBBBBB\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				file, err := os.OpenFile(path, flag, 0)
				if err == nil {
					files = append(files, file)
					t.Cleanup(func() { _ = file.Close() })
				}
				return file, err
			})
			if fail != "" {
				if !errors.Is(err, os.ErrPermission) || term != nil {
					t.Fatalf("failed open returned %v, %v", term, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				// The files stand for a console but have no input buffer to flush: Confirm refuses them
				// as they are, and reads the answer once their descriptor is hidden.
				if err := Confirm(t.Context(), term, bytes.NewReader(make([]byte, 6))); !errors.Is(err, ErrNotConfirmed) {
					t.Fatalf("confirmation without the flush of the console input: %v", err)
				}
				plain := struct {
					io.Reader
					io.Writer
				}{term, term}
				if err := Confirm(t.Context(), plain, bytes.NewReader(make([]byte, 6))); err != nil {
					t.Fatalf("confirmation using separate handles: %v", err)
				}
				if err := term.Close(); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range files {
				// Stat of a closed file does not return os.ErrClosed on Windows; a second Close does.
				if err := file.Close(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("handle remains open: %v", err)
				}
			}
		})
	}
}

func TestWindowsConfirmationRefusesBlindAndBrokenIO(t *testing.T) {
	for _, input := range []string{"y\n", "\n", "BBBBBC\n"} {
		term := struct {
			io.Reader
			io.Writer
		}{strings.NewReader(input), io.Discard}
		if err := Confirm(t.Context(), term, bytes.NewReader(make([]byte, 6))); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("blind answer accepted: %v", err)
		}
	}
	file, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	for _, term := range []io.ReadWriter{
		struct {
			io.Reader
			io.Writer
		}{file, io.Discard},
		struct {
			io.Reader
			io.Writer
		}{strings.NewReader("BBBBBB\n"), file},
	} {
		if err := Confirm(t.Context(), term, bytes.NewReader(make([]byte, 6))); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("broken terminal accepted: %v", err)
		}
	}
}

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

// TestParentLink: Windows does not re-parent an orphan, so a parent id that now names a process
// started after the child (a reused id) ends the walk as the root of the tree does; an older
// parent is followed, and so is one whose start time cannot be read. TestCheckOverSnapshot
// covers a parent that is no longer running.
func TestParentLink(t *testing.T) {
	starts := map[uint32]int64{10: 100, 20: 50, 30: 200}
	start := func(pid uint32) (int64, error) {
		if s, ok := starts[pid]; ok {
			return s, nil
		}
		return 0, errors.New("access denied")
	}
	for _, tc := range []struct {
		name        string
		child, ppid uint32
		want        int
	}{
		{"older parent", 10, 20, 20},
		{"parent id reused", 10, 30, 0},
		{"parent start unreadable", 10, 40, 40},
		{"child start unreadable", 40, 30, 30},
		{"no parent", 10, 0, 0},
	} {
		if got := parentLink(tc.child, tc.ppid, start); got != tc.want {
			t.Errorf("%s: parentLink(%d, %d) = %d, want %d", tc.name, tc.child, tc.ppid, got, tc.want)
		}
	}
}

// TestToolhelpTreeWalksToTheTop: the walk over the real ancestors of this process ends without
// an error, although the parent of the topmost one has exited.
func TestToolhelpTreeWalksToTheTop(t *testing.T) {
	pid := os.Getpid()
	for range MaxAncestors {
		args, parent, err := systemTree().Process(t.Context(), pid)
		if err != nil {
			t.Fatalf("Process(%d): %v", pid, err)
		}
		t.Logf("%d %q, parent %d", pid, args, parent)
		if parent <= 0 {
			return
		}
		pid = parent
	}
}

// TestControllingConsoleWrites: the controlling terminal accepts the prompt of Confirm, and
// what was typed ahead on it can be discarded. The input handle CONIN$ alone cannot be written
// to.
func TestControllingConsoleWrites(t *testing.T) {
	term, err := openControlling()
	if err != nil { // the test runner has no console: give this process one
		if r, _, errno := syscall.NewLazyDLL("kernel32.dll").NewProc("AllocConsole").Call(); r == 0 {
			t.Fatalf("no console: %v; AllocConsole: %v", err, errno)
		}
		if term, err = openControlling(); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = term.Close() }()
	if _, err := term.Write([]byte("console test\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, ok := term.(syscall.Conn); !ok {
		t.Fatal("the console hides its input handle: Confirm would not discard what was typed ahead")
	}
	if err := discardTypeAhead(term); err != nil {
		t.Fatalf("discard what was typed ahead: %v", err)
	}
}
