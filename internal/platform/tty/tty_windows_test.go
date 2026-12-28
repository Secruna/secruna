// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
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
// (CreateToolhelp32Snapshot) names the executable of this test process and its parent.
func TestToolhelpTreeReadsThisProcess(t *testing.T) {
	args, parent, err := systemTree().Process(t.Context(), os.Getpid())
	if err != nil {
		t.Fatalf("Process(self): %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 1 || !strings.EqualFold(args[0], filepath.Base(exe)) {
		t.Errorf("args %q, want [%q]", args, filepath.Base(exe))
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
