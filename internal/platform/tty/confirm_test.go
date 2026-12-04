// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package tty

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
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

var shownCode = regexp.MustCompile(`type this code: ([` + CodeAlphabet + `]{6})`)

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
// and standard streams, and plays the driver on the master: answer is called with the master
// and the screen collected so far. It returns the helper's exit code and the screen.
func drive(t *testing.T, answer func(master io.Writer, sc *screen)) (int, string) {
	t.Helper()
	master, slaveName := openPTY(t)
	defer func() { _ = master.Close() }()
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pseudo-terminal slave: %v", err)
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
	answer(master, sc)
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
// is refused, also when it answers before the challenge is shown or several times.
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
			code, out := drive(t, func(master io.Writer, _ *screen) {
				_, _ = io.WriteString(master, input) // written blind, before or after the challenge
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

// TestPseudoTerminalReaderConfirms is the positive control of the criterion and the residual
// limit stated in guard-runtime §12.5: a driver that reads the terminal and types the shown
// code back is accepted.
func TestPseudoTerminalReaderConfirms(t *testing.T) {
	t.Parallel()
	code, out := drive(t, func(master io.Writer, sc *screen) {
		for range 3000 {
			if m := shownCode.FindStringSubmatch(sc.String()); m != nil {
				_, _ = io.WriteString(master, strings.ToLower(m[1])+"\n")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	if code != helperConfirmed {
		t.Fatalf("a driver typing the shown code: exit %d, want 0\nscreen: %q", code, out)
	}
}

// codeTerminal is a terminal that answers with input, or with the shown code when input is "".
type codeTerminal struct {
	out   bytes.Buffer
	input string
	in    io.Reader
	err   error // returned by Write
}

func (c *codeTerminal) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.out.Write(p)
}

func (c *codeTerminal) Read(p []byte) (int, error) {
	if c.in == nil {
		answer := c.input
		if m := shownCode.FindStringSubmatch(c.out.String()); answer == "" && m != nil {
			answer = m[1] + "\n"
		}
		c.in = strings.NewReader(answer)
	}
	return c.in.Read(p)
}

// blocking is a terminal on which nobody types.
type blocking struct{ bytes.Buffer }

func (*blocking) Read([]byte) (int, error) { select {} }

func TestConfirm(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	cases := []struct {
		name string
		term io.ReadWriter
		rnd  io.Reader
		ctx  context.Context
		ok   bool
	}{
		{name: "shown code typed back", term: &codeTerminal{}, ok: true},
		{name: "fixed code from the injected source", term: &codeTerminal{input: "bbbbbb\n"}, rnd: bytes.NewReader(make([]byte, 6)), ok: true},
		{name: "byte values at or above 252 are drawn again", term: &codeTerminal{input: "BBBBBC\n"}, rnd: bytes.NewReader([]byte{252, 255, 0, 0, 0, 0, 0, 1}), ok: true},
		{name: "y", term: &codeTerminal{input: "y\n"}},
		{name: "empty", term: &codeTerminal{input: "\n"}},
		{name: "end of input", term: &codeTerminal{input: "x"}},
		{name: "wrong code", term: &codeTerminal{input: "BBBBBC\n"}, rnd: bytes.NewReader(make([]byte, 6))},
		{name: "code with trailing text", term: &codeTerminal{input: "BBBBBBX\n"}, rnd: bytes.NewReader(make([]byte, 6))},
		{name: "random source fails", term: &codeTerminal{}, rnd: bytes.NewReader(nil)},
		{name: "terminal write fails", term: &codeTerminal{err: errors.New("gone")}},
		{name: "nil terminal"},
		{name: "nobody types and the time is up", term: &blocking{}, ctx: cancelled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := c.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			err := Confirm(ctx, c.term, c.rnd)
			if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrNotConfirmed) {
				t.Fatalf("Confirm = %v, want ok %t", err, c.ok)
			}
		})
	}
}
