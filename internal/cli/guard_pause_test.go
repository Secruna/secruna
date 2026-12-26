// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
)

var typedCode = regexp.MustCompile(`[BCDFGHJKLMNPQRSTVWXZ2-9]{6}`)

// codeTerm is a controlling terminal on which the person types back the code printed to it
// (guard-runtime §10.2); typo types a different code.
type codeTerm struct {
	out  bytes.Buffer
	in   io.Reader
	typo bool
}

func (c *codeTerm) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *codeTerm) Close() error                { return nil }
func (c *codeTerm) Read(p []byte) (int, error) {
	if c.in == nil {
		codes := typedCode.FindAllString(c.out.String(), -1)
		code := "NOCODE"
		if len(codes) > 0 {
			code = codes[len(codes)-1]
		}
		if c.typo {
			code = strings.ToLower(code[:5]) + "!"
		}
		c.in = strings.NewReader(code + "\n")
	}
	return c.in.Read(p)
}

// typist is a person at an interactive terminal who types back the code.
func typist(term *codeTerm) tty.Inputs {
	in := person("")
	in.Open = func() (io.ReadWriteCloser, error) { return term, nil }
	return in
}

type pauseFixture struct {
	clock *approveClock
	store state.PauseStore
	opts  cli.GuardPauseOptions
}

func newPauseFixture(t *testing.T, system string) *pauseFixture {
	t.Helper()
	c := &approveClock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}
	home := t.TempDir()
	f := &pauseFixture{
		clock: c,
		store: state.PauseStore{Home: home, Now: c.Now, Log: cli.PauseEvents(home, "0.0.0-test", c.Now)},
		opts:  cli.GuardPauseOptions{For: "15m", Reason: "bootstrap script", SystemPath: filepath.Join(t.TempDir(), "absent.yaml")},
	}
	if system != "" {
		f.opts.SystemPath = filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(f.opts.SystemPath, []byte(system), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *pauseFixture) run(t *testing.T, in tty.Inputs) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.GuardPause(t.Context(), f.opts, in, f.store, &out, &errOut)
	return code, out.String(), errOut.String()
}

// paused reads the pause as a reader without a log (guard status does): ending an expired pause
// and logging guard.resumed is the hook's job (TestHookEndsExpiredPause), not this test's.
func (f *pauseFixture) paused(t *testing.T) bool {
	t.Helper()
	reader := f.store
	reader.Log = nil
	_, ok, err := reader.Active(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestGuardPauseInteractive: acceptance criterion 2 (US-3.17 row 1). In a fake terminal,
// guard pause --for 15m --reason "bootstrap script" asks for the typed code, writes the pause
// and logs guard.paused. The store and resolver are also checked in isolation: the resolver
// honours the supplied pause flag; ending the pause after expiry is left to the hook.
// TestPipelineFollowsPauseStore exercises the hook's own pause-file handling.
func TestGuardPauseInteractive(t *testing.T) {
	t.Parallel()
	f := newPauseFixture(t, "")
	term := &codeTerm{}
	code, stdout, stderr := f.run(t, typist(term))
	if code != cli.ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	shown := typedCode.FindAllString(term.out.String(), -1)
	if len(shown) == 0 || strings.Contains(stdout+stderr, shown[len(shown)-1]) {
		t.Fatalf("the typed code was not printed to the terminal only: terminal %q, stdout %q", term.out.String(), stdout)
	}
	// TestPipelineFollowsPauseStore backs both parts of the second sentence through the hook.
	const message = "Guard is paused for interactive sessions until 2026-11-20T09:15:00Z. " +
		"Built-in rules stay enforced; unattended sessions ignore the pause.\n"
	if stdout != message {
		t.Fatalf("stdout = %q, want %q", stdout, message)
	}
	log := events(t, f.store.Home)
	if !strings.Contains(log, `"type":"guard.paused"`) || !strings.Contains(log, `"reason":"bootstrap script"`) {
		t.Fatalf("guard.paused not logged:\n%s", log)
	}

	resolve := func(rule, decision, session string) hook.Outcome {
		paused := session == "interactive" && f.paused(t) // supplied explicitly for this resolver unit check
		return hook.Resolver{NativePrompt: hook.DefaultNativePrompt()}.Resolve(t.Context(), hook.Request{
			Decision: decision, Mode: "enforce", RuleID: rule, Reason: "Policy rule.", SessionMode: session,
			Client: "claude-code", Event: "PreToolUse", Paused: paused,
		}).Outcome
	}
	f.clock.Add(15*time.Minute - time.Second)
	if got := resolve("org/no-fetch", "blocked", "interactive"); got != hook.NoObjection {
		t.Fatalf("paused interactive org decision: %s", got)
	}
	if got := resolve("builtin/guard-commands", "blocked", "interactive"); got != hook.Deny {
		t.Fatalf("paused builtin decision: %s", got)
	}
	if got := resolve("org/no-fetch", "blocked", "unattended"); got == hook.NoObjection {
		t.Fatal("an unattended session followed the pause")
	}
	f.clock.Add(time.Second)
	if got := resolve("org/no-fetch", "blocked", "interactive"); got != hook.Deny {
		t.Fatalf("after expiry: %s", got)
	}
	// The expired pause is ended by the first hook call (TestHookEndsExpiredPause). A reader
	// without a log must leave the file: once it is gone, no hook can log guard.resumed.
	if _, err := os.Stat(filepath.Join(f.store.Home, "state", "pause.json")); err != nil {
		t.Fatalf("a reader without a log removed the expired pause: %v", err)
	}
}

// TestGuardPauseRefused: acceptance criteria 3 and 4 (US-3.17 rows 2 and 3): no TTY, an agent
// marker, allow_pause: false in the system policy, --for 61m, a missing reason and a mistyped
// code each exit 2 and leave no pause.
func TestGuardPauseRefused(t *testing.T) {
	t.Parallel()
	noTTY := person("")
	noTTY.StdinTerminal = false
	agent := typist(&codeTerm{})
	agent.Getenv = func(name string) string {
		if name == "CLAUDE_CODE_CHILD_SESSION" {
			return "1"
		}
		return ""
	}
	cases := []struct {
		name, system, want string
		edit               func(*cli.GuardPauseOptions)
		in                 tty.Inputs
	}{
		{name: "no TTY", in: noTTY, want: "must be run by a person in an interactive terminal"},
		{name: "agent marker", in: agent, want: "must be run by a person in an interactive terminal"},
		{name: "system allow_pause false", system: "version: 1\nname: acme\nsettings: {allow_pause: false}\n", in: typist(&codeTerm{}), want: "allow_pause"},
		{name: "system does not parse", system: "version: [", in: typist(&codeTerm{}), want: "cannot be read"},
		{name: "61 minutes", edit: func(o *cli.GuardPauseOptions) { o.For = "61m" }, in: typist(&codeTerm{}), want: "--for"},
		{name: "no reason", edit: func(o *cli.GuardPauseOptions) { o.Reason = "" }, in: typist(&codeTerm{}), want: "--reason"},
		{name: "mistyped code", in: typist(&codeTerm{typo: true}), want: "code"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newPauseFixture(t, tc.system)
			if tc.edit != nil {
				tc.edit(&f.opts)
			}
			code, _, stderr := f.run(t, tc.in)
			if code != cli.ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q; want 2 and %q", code, stderr, tc.want)
			}
			if _, err := os.Stat(filepath.Join(f.store.Home, "state", "pause.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused pause left state/pause.json: %v", err)
			}
		})
	}
}

// TestGuardCommandsWithoutTerminal: the commands as the binary builds them refuse when standard
// input is not a terminal (US-3.17 row 2), and an unknown flag is a usage error.
func TestGuardCommandsWithoutTerminal(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"pause", "--for", "15m", "--reason", "bootstrap script"},
		{"pause", "--end"},
		{"except", "add", "--rule", "system/no-fetch", "--when", "{kind: net_fetch}", "--then", "auto", "--reason", "r", "--expires", "2026-11-30"},
		{"except", "remove", "exc-0000000a"},
	} {
		stdin, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := cli.RunGuardCommand(t.Context(), stdin, args, &out, &errOut)
		_ = stdin.Close()
		if code != cli.ExitUsage || !strings.Contains(errOut.String(), "must be run by a person in an interactive terminal") {
			t.Fatalf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
	var out bytes.Buffer
	if code := cli.RunGuardCommand(t.Context(), nil, []string{"pause", "--forever"}, &out, &out); code != cli.ExitUsage {
		t.Fatalf("unknown flag: exit %d", code)
	}
}

// silentTerm is a controlling terminal on which nobody types: Read ends when it is closed.
type silentTerm struct{ closed chan struct{} }

func (s *silentTerm) Write(p []byte) (int, error) { return len(p), nil }
func (s *silentTerm) Read([]byte) (int, error)    { <-s.closed; return 0, io.EOF }
func (s *silentTerm) Close() error                { close(s.closed); return nil }

// TestGuardPauseCodeTimeout: a code that is not typed within 60 seconds refuses the pause
// (guard-runtime §10.2); the bubble's clock measures the wait.
func TestGuardPauseCodeTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newPauseFixture(t, "")
		in := person("")
		in.Open = func() (io.ReadWriteCloser, error) { return &silentTerm{closed: make(chan struct{})}, nil }
		start := time.Now()
		code, _, stderr := f.run(t, in)
		if code != cli.ExitUsage || !strings.Contains(stderr, "within 60 seconds") {
			t.Fatalf("exit %d, stderr %q; want 2 and the time limit", code, stderr)
		}
		if waited := time.Since(start); waited != 60*time.Second {
			t.Fatalf("waited %s for the code, want 60s", waited)
		}
		if f.paused(t) {
			t.Fatal("paused without the typed code")
		}
	})
}

// TestGuardPauseEndUnrecorded: when --end ends the pause but cannot record its end, the command
// fails and says that the pause is over.
func TestGuardPauseEndUnrecorded(t *testing.T) {
	t.Parallel()
	f := newPauseFixture(t, "")
	if code, _, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK {
		t.Fatalf("pause: exit %d %s", code, stderr)
	}
	if err := os.MkdirAll(filepath.Join(f.store.Home, "state", "pause-ended.json", "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.opts = cli.GuardPauseOptions{End: true, SystemPath: f.opts.SystemPath}
	code, _, stderr := f.run(t, typist(&codeTerm{}))
	if code != cli.ExitInternal || !strings.Contains(stderr, "the pause ended, but") {
		t.Fatalf("--end: exit %d, stderr %q; want an internal error that names the end", code, stderr)
	}
	if f.paused(t) {
		t.Fatal("still paused")
	}
}

// TestGuardPauseEnd: --end ends the pause and logs guard.resumed with ended_by: command.
func TestGuardPauseEnd(t *testing.T) {
	t.Parallel()
	f := newPauseFixture(t, "")
	if code, _, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK {
		t.Fatalf("pause: exit %d %s", code, stderr)
	}
	f.opts = cli.GuardPauseOptions{End: true, SystemPath: f.opts.SystemPath}
	if code, stdout, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK || !strings.Contains(stdout, "ended") {
		t.Fatalf("--end: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if f.paused(t) {
		t.Fatal("still paused")
	}
	if log := events(t, f.store.Home); !strings.Contains(log, `"ended_by":"command"`) {
		t.Fatalf("guard.resumed (command) not logged:\n%s", log)
	}
	if code, _, _ := f.run(t, typist(&codeTerm{})); code != cli.ExitFindings {
		t.Fatalf("--end without a pause: exit %d, want 1", code)
	}
}
