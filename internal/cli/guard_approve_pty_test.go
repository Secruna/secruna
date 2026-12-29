// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package cli_test

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/platform/tty"
)

// approveChild is the first argument of the child process of TestGuardApproveOnPseudoTerminal;
// the Guard home and the decision id follow it.
const approveChild = "approve-child"

// TestGuardApproveChild is not a test of its own: it is the child process of
// TestGuardApproveOnPseudoTerminal and returns at once in every other run. It runs guard approve
// on its real standard streams and controlling terminal. Only the environment and the process
// tree are a person's, because the tests may themselves run below an agent, which the caller
// check refuses.
func TestGuardApproveChild(t *testing.T) {
	if flag.NArg() != 3 || flag.Arg(0) != approveChild {
		return
	}
	home, did := flag.Arg(1), flag.Arg(2)
	in, p := tty.System(os.Stdin, os.Stdout), person("")
	in.Getenv, in.Processes, in.Parent = p.Getenv, p.Processes, p.Parent
	now := func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) } // approveStore's time
	store := grants.Store{Home: home, Now: now, Log: cli.GrantEvents(home, "0.0.0-test", now)}
	os.Exit(cli.GuardApprove(t.Context(), did, in, store, os.Stdout, os.Stderr))
}

// ptyScreen collects what the child writes to the terminal.
type ptyScreen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *ptyScreen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *ptyScreen) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

var approveCode = regexp.MustCompile(`type this code: ([A-Z0-9]{6})`)

// approveOnPTY runs guard approve did in a child process whose controlling terminal and standard
// streams are a new pseudo-terminal. The driver types first without reading the terminal; then,
// with read set, the code that the terminal shows, or else blind, again and again until the
// child ends, because the command discards what was typed before it showed the code.
func approveOnPTY(t *testing.T, home, did, first, blind string, read bool) (int, string) {
	t.Helper()
	master, slaveName := openPTY(t)
	defer func() { _ = master.Close() }()
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pseudo-terminal slave: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second) // ends a hung child only
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuardApproveChild$", approveChild, home, did) //nolint:gosec // G702: the test binary starts itself as the child.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		t.Fatalf("start the child: %v", err)
	}
	_ = slave.Close()
	sc := &ptyScreen{}
	drained := make(chan struct{})
	go func() { _, _ = io.Copy(sc, master); close(drained) }()
	_, _ = io.WriteString(master, first)
	for ended := false; !ended; {
		if m := approveCode.FindStringSubmatch(sc.String()); read && m != nil {
			_, _ = io.WriteString(master, m[1]+"\n")
			break
		}
		if !read {
			_, _ = io.WriteString(master, blind)
		}
		select {
		case <-drained:
			ended = true
		case <-time.After(20 * time.Millisecond):
		}
	}
	err = cmd.Wait()
	select { // the master reads end of file or EIO once the child has closed the slave
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	_ = master.Close()
	<-drained
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("the child did not finish: %v", err)
	}
	return cmd.ProcessState.ExitCode(), sc.String()
}

// TestGuardApproveOnPseudoTerminal (SEC-26 (c)): a process that drives guard approve through a
// real pseudo-terminal and knows the decision id, but does not read the code from the terminal,
// gets no grant. One that reads the terminal does: the positive control, and the stated limit.
func TestGuardApproveOnPseudoTerminal(t *testing.T) {
	t.Parallel()
	y := func(string) string { return "y\n" }
	id := func(did string) string { return did + "\n" }
	for _, c := range []struct {
		name  string
		first func(did string) string // typed once
		blind func(did string) string // then typed until the child ends; nil with read
		read  bool
		code  int
		shown bool // the code is reached and shown on the terminal
	}{
		{name: "blind y", first: y, blind: y, code: cli.ExitFindings},
		{name: "id, then blind y", first: id, blind: y, code: cli.ExitUsage, shown: true},
		{name: "id typed again and again", first: id, blind: id, code: cli.ExitUsage, shown: true},
		{name: "id, then the code read from the terminal", first: id, read: true, code: cli.ExitOK, shown: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, _ := approveStore(t)
			did := pending(t, s)
			blind := ""
			if c.blind != nil {
				blind = c.blind(did)
			}
			code, screen := approveOnPTY(t, s.Home, did, c.first(did), blind, c.read)
			if code != c.code || approveCode.MatchString(screen) != c.shown {
				t.Fatalf("exit %d, want %d; code shown, want %t; screen:\n%s", code, c.code, c.shown, screen)
			}
			if strings.Contains(screen, strings.TrimSpace(approveDone)) != c.read {
				t.Errorf("success text shown, want %t; screen:\n%s", c.read, screen)
			}
			if ok, err := s.Consume(t.Context(), "sha256:aa", approveRule, "evt_x"); ok != c.read || err != nil {
				t.Errorf("grant written %t (%v), want %t", ok, err, c.read)
			}
		})
	}
}
