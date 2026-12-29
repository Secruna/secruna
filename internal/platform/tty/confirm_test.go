// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package tty

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// helperEnv makes the test binary, started by a test of this file on a pseudo-terminal, run
// the confirmation on its controlling terminal instead of the tests.
const helperEnv = "SECRUNA_TTY_CONFIRM_HELPER"

// The exit codes of the helper.
const (
	helperConfirmed = 0
	helperRefused   = 3
	helperNoTerm    = 4
)

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		os.Exit(confirmHelper())
	}
	os.Exit(m.Run())
}

// confirmHelper is the child process: it opens its controlling terminal, as the commands do,
// and asks for the typed code on it.
func confirmHelper() int {
	term, err := openControlling()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "open controlling terminal:", err)
		return helperNoTerm
	}
	defer func() { _ = term.Close() }()
	if Confirm(context.Background(), term, nil) != nil {
		return helperRefused
	}
	return helperConfirmed
}

// screen collects what the child writes to the terminal.
type screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screen) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

// drive starts the helper with the slave of a new pseudo-terminal as its controlling terminal
// and standard streams, and plays the driver on the master: typeAhead is typed before the
// helper starts, then answer is called with the master, the screen collected so far and a
// channel that is closed when the helper has ended. It returns the helper's exit code and the
// screen.
func drive(t *testing.T, typeAhead string, answer func(master io.Writer, sc *screen, ended <-chan struct{})) (int, string) {
	t.Helper()
	master, slaveName := openPTY(t)
	defer func() { _ = master.Close() }()
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pseudo-terminal slave: %v", err)
	}
	if _, err := io.WriteString(master, typeAhead); err != nil {
		_ = slave.Close()
		t.Fatalf("type ahead: %v", err)
	}
	// The watchdog only ends a hung child; no result depends on it.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$") //nolint:gosec // G702: the test binary starts itself as the child.
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		t.Fatalf("start the helper: %v", err)
	}
	_ = slave.Close()
	sc := &screen{}
	drained := make(chan struct{})
	go func() { _, _ = io.Copy(sc, master); close(drained) }()
	answer(master, sc, drained)
	err = cmd.Wait()
	select { // the master reads end of file or EIO once the child has closed the slave
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	_ = master.Close()
	<-drained
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, sc.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), sc.String()
	}
	t.Fatalf("the helper did not finish: %v", err)
	return -1, ""
}

// TestPseudoTerminalDriverCannotConfirm is acceptance criterion 2 (SEC-26 (c)): a process that
// drives the command through a pseudo-terminal and answers "y" without reading the challenge
// is refused, also when it answers before the challenge is shown or several times. Input typed
// before the challenge is discarded, so the driver repeats its answer until the command ends.
func TestPseudoTerminalDriverCannotConfirm(t *testing.T) {
	t.Parallel()
	for name, input := range map[string]string{
		"y":          "y\n",
		"yes":        "yes\n",
		"repeated y": "y\ny\ny\n",
		"empty line": "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := drive(t, input, func(master io.Writer, _ *screen, ended <-chan struct{}) {
				typeBlind(master, input, ended)
			})
			if code != helperRefused {
				t.Fatalf("a blind driver typing %q: exit %d, want %d (refused)\nscreen: %q", input, code, helperRefused, out)
			}
			if !shownCode.MatchString(out) {
				t.Fatalf("the challenge was not shown on the terminal: %q", out)
			}
		})
	}
}

// typeBlind types input every 50 ms, without reading the terminal, until the child has ended.
func typeBlind(master io.Writer, input string, ended <-chan struct{}) {
	for {
		select {
		case <-ended:
			return
		case <-time.After(50 * time.Millisecond):
			_, _ = io.WriteString(master, input)
		}
	}
}

// typeShownCode reads the terminal and types the code it shows, in lower case.
func typeShownCode(master io.Writer, sc *screen, ended <-chan struct{}) {
	for {
		if m := shownCode.FindStringSubmatch(sc.String()); m != nil {
			_, _ = io.WriteString(master, strings.ToLower(m[1])+"\n")
			return
		}
		select {
		case <-ended:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestPseudoTerminalReaderConfirms is the positive control of the criterion and the residual
// limit stated in guard-runtime §12.5: a driver that reads the terminal and types the shown
// code back is accepted.
func TestPseudoTerminalReaderConfirms(t *testing.T) {
	t.Parallel()
	code, out := drive(t, "", typeShownCode)
	if code != helperConfirmed {
		t.Fatalf("a driver typing the shown code: exit %d, want 0\nscreen: %q", code, out)
	}
}

// TestPseudoTerminalTypeAheadIsDiscarded: whole lines and an unfinished line typed before the
// challenge is shown are not taken as the answer; the code typed after it is.
func TestPseudoTerminalTypeAheadIsDiscarded(t *testing.T) {
	t.Parallel()
	for name, typeAhead := range map[string]string{"lines": "y\n\n", "unfinished line": "y"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out := drive(t, typeAhead, typeShownCode)
			if code != helperConfirmed {
				t.Fatalf("the shown code after type-ahead %q: exit %d, want 0\nscreen: %q", typeAhead, code, out)
			}
		})
	}
}

// TestConfirmRefusesWithoutFlush: a terminal device whose pending input cannot be discarded (a
// file that is no terminal) refuses before the code is shown.
func TestConfirmRefusesWithoutFlush(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "file")
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := Confirm(t.Context(), f, nil); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("Confirm = %v, want ErrNotConfirmed", err)
	}
	if out, err := os.ReadFile(name); err != nil || len(out) != 0 {
		t.Fatalf("written %q (%v), want nothing", out, err)
	}
}
