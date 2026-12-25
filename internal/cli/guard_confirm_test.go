// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
)

// notTerminal is a caller whose standard input is not a terminal.
func notTerminal() tty.Inputs {
	in := person("")
	in.StdinTerminal = false
	return in
}

// applied reports whether guard apply left a manifest below the test home of dir.
func applied(t *testing.T, dir string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(dir, "home", ".secruna", "state", "applied.json"))
	return err == nil
}

const refusal = "must be run by a person in an interactive terminal"

// TestApplyRemoveWithoutTerminal is acceptance criterion 3 for guard apply and guard remove
// (SEC-26 (b), guard-runtime §10.2, §12.5): with standard input not a terminal and a
// non-root user, apply and remove exit 2 and change nothing, with or without --yes.
func TestApplyRemoveWithoutTerminal(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--client", "claude-code", "--yes"}, {"--client", "claude-code"}} {
		code, _, errs := guardApplyAs(t, notTerminal(), false, args...)
		if code != cli.ExitUsage || !strings.Contains(errs, refusal) {
			t.Fatalf("apply %v: exit %d, stderr %q; want 2 and the refusal", args, code, errs)
		}
		if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) || applied(t, dir) {
			t.Fatalf("apply %v without a terminal changed the settings", args)
		}
	}
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("apply as a person: exit %d; stderr:\n%s", code, errs)
	}
	installed, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--yes"}, {}} {
		code, _, errs := guardRemoveAs(t, notTerminal(), false, args...)
		if code != cli.ExitUsage || !strings.Contains(errs, refusal) {
			t.Fatalf("remove %v: exit %d, stderr %q; want 2 and the refusal", args, code, errs)
		}
		if got, _ := os.ReadFile(settings); !bytes.Equal(got, installed) || !applied(t, dir) {
			t.Fatalf("remove %v without a terminal changed the settings", args)
		}
	}
}

// TestApplyRemoveBlindAnswer: a caller at a terminal who answers "y" without reading the code
// shown on the terminal can neither apply nor remove (the blind "Apply? [y/N]" prompt is gone).
func TestApplyRemoveBlindAnswer(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--client", "claude-code", "--yes"}, {"--client", "claude-code"}} {
		if code, _, errs := guardApplyAs(t, person("y\n"), false, args...); code != cli.ExitUsage {
			t.Fatalf("apply %v answered y: exit %d, stderr %q; want 2", args, code, errs)
		}
		if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) || applied(t, dir) {
			t.Fatalf("apply %v answered y changed the settings", args)
		}
	}
	if code, _, errs := guardApply(t, "--client", "claude-code"); code != cli.ExitOK {
		t.Fatalf("apply typing the code: exit %d; stderr:\n%s", code, errs)
	}
	if code, _, errs := guardRemoveAs(t, person("y\n"), false); code != cli.ExitUsage || !applied(t, dir) {
		t.Fatalf("remove answered y: exit %d, stderr %q; want 2 and the install kept", code, errs)
	}
}

// TestApplyRemoveUnattendedRoot: the only case without a terminal and a code is --yes, standard
// input not a terminal and the effective user root (system-scope deployment, §10.2).
func TestApplyRemoveUnattendedRoot(t *testing.T) {
	_, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := guardApplyAs(t, notTerminal(), true, "--client", "claude-code"); code != cli.ExitUsage {
		t.Fatalf("root without --yes: exit %d, stderr %q; want 2", code, errs)
	}
	if code, _, errs := guardApplyAs(t, notTerminal(), true, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("root with --yes: exit %d; stderr:\n%s", code, errs)
	}
	code, out, errs := guardRemoveAs(t, notTerminal(), true, "--yes", "--client", "claude-code", "--scope", "user")
	if code != cli.ExitOK || !strings.Contains(out, "byte-identical") {
		t.Fatalf("root remove with --yes: exit %d; stdout %q; stderr %q", code, out, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatal("settings not restored")
	}
}

// TestApplyRemoveRootAtTerminal: root with --yes at an interactive terminal is asked for the
// code like everyone else, because only standard input that is not a terminal makes a run
// unattended (§10.2). A blind "y" changes nothing; typing the code shown completes the command.
func TestApplyRemoveRootAtTerminal(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	apply := []string{"--client", "claude-code", "--yes"}
	remove := []string{"--yes", "--client", "claude-code", "--scope", "user"}
	if code, _, errs := guardApplyAs(t, person("y\n"), true, apply...); code != cli.ExitUsage {
		t.Errorf("root apply answered y: exit %d, stderr %q; want 2", code, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) || applied(t, dir) {
		t.Fatal("root apply answered y changed the settings")
	}
	if code, _, errs := guardApplyAs(t, typist(&codeTerm{}), true, apply...); code != cli.ExitOK {
		t.Fatalf("root apply typing the code: exit %d; stderr:\n%s", code, errs)
	}
	installed, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := guardRemoveAs(t, person("y\n"), true, remove...); code != cli.ExitUsage {
		t.Errorf("root remove answered y: exit %d, stderr %q; want 2", code, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, installed) || !applied(t, dir) {
		t.Fatal("root remove answered y changed the settings")
	}
	if code, _, errs := guardRemoveAs(t, typist(&codeTerm{}), true, remove...); code != cli.ExitOK {
		t.Fatalf("root remove typing the code: exit %d; stderr:\n%s", code, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatal("settings not restored")
	}
}

// TestStateChangingCommandsWithoutTerminal is acceptance criterion 3 (SEC-26 (b)): with
// standard input not a terminal, each state-changing command that this build has exits 2 and
// writes nothing below $SECRUNA_HOME. guard apply and guard remove are
// TestApplyRemoveWithoutTerminal; login and logout are TestLoginLogoutCallerCheck.
func TestStateChangingCommandsWithoutTerminal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SECRUNA_HOME", home)
	approve := func(ctx context.Context, in *os.File, args []string, out, errOut io.Writer) int {
		return cli.RunGuardApprove(ctx, in, args[1:], out, errOut)
	}
	trust := func(ctx context.Context, in *os.File, args []string, out, errOut io.Writer) int {
		return cli.RunGuardTrust(ctx, in, args[1:], out, errOut)
	}
	for _, c := range []struct {
		args []string
		run  func(context.Context, *os.File, []string, io.Writer, io.Writer) int
	}{
		{[]string{"approve", "d_abc123"}, approve},
		{[]string{"trust", t.TempDir()}, trust},
		{[]string{"pause", "--for", "5m", "--reason", "r"}, cli.RunGuardCommand},
		{[]string{"pause", "--end"}, cli.RunGuardCommand},
		{[]string{"except", "add", "--rule", "system/r", "--when", "{kind: net_fetch}", "--then", "auto", "--reason", "r", "--expires", "2026-11-30"}, cli.RunGuardCommand},
		{[]string{"except", "remove", "exc-0000000a"}, cli.RunGuardCommand},
	} {
		stdin, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := c.run(t.Context(), stdin, c.args, &out, &errOut)
		_ = stdin.Close()
		if code != cli.ExitUsage || !strings.Contains(errOut.String(), refusal) {
			t.Errorf("%v: exit %d, stderr %q; want 2 and the refusal", c.args, code, errOut.String())
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("%v: $SECRUNA_HOME changed: %v %v", c.args, entries, err)
		}
	}
}

// TestStateChangingCommandsStdinOnly is acceptance criterion 3 with standard input as the only
// input of the caller check that fails: standard output is a terminal, the controlling terminal
// opens, the environment and the process tree are a person's. approve, trust, pause and except
// exit 2 with the refusal and write nothing below their home.
func TestStateChangingCommandsStdinOnly(t *testing.T) {
	ctx := t.Context()
	now := func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) }
	for name, run := range map[string]func(home string, out, errOut io.Writer) int{
		"approve": func(home string, out, errOut io.Writer) int {
			return cli.GuardApprove(ctx, "d_abc123", notTerminal(), grants.Store{Home: home, Now: now}, out, errOut)
		},
		"trust": func(home string, out, errOut io.Writer) int {
			return cli.GuardTrust(ctx, cli.GuardTrustOptions{Path: t.TempDir()}, notTerminal(), state.TrustStore{Home: home, Now: now}, out, errOut)
		},
		"pause": func(home string, out, errOut io.Writer) int {
			opts := cli.GuardPauseOptions{For: "5m", Reason: "r", SystemPath: filepath.Join(home, "absent.yaml")}
			return cli.GuardPause(ctx, opts, notTerminal(), state.PauseStore{Home: home, Now: now}, out, errOut)
		},
		"except add": func(home string, out, errOut io.Writer) int {
			opts := cli.GuardExceptOptions{Rule: "system/r", When: "{kind: net_fetch}", Then: "auto", Reason: "r", Expires: "2026-11-30", Scope: "user"}
			return cli.GuardExceptAdd(ctx, opts, notTerminal(), state.ExceptionStore{Home: home, Now: now}, out, errOut)
		},
		"except remove": func(home string, out, errOut io.Writer) int {
			return cli.GuardExceptRemove(ctx, "exc-0000000a", cli.GuardExceptOptions{}, notTerminal(), state.ExceptionStore{Home: home, Now: now}, out, errOut)
		},
	} {
		home := t.TempDir()
		var out, errOut bytes.Buffer
		if code := run(home, &out, &errOut); code != cli.ExitUsage || !strings.Contains(errOut.String(), refusal) {
			t.Errorf("%s: exit %d, stderr %q; want 2 and the refusal", name, code, errOut.String())
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Errorf("%s: home changed: %v %v", name, entries, err)
		}
	}
}

// TestApplyRemoveUnattendedRootAgent: the unattended case (--yes, root, standard input not a
// terminal) skips the terminal and the code, not the agent part of the caller check. An agent
// marker in the environment, an agent ancestor, or a process tree that cannot be read refuses
// apply and remove with exit 2 and leaves the settings unchanged.
func TestApplyRemoveUnattendedRootAgent(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	marker := notTerminal()
	marker.Getenv = func(name string) string {
		if name == "CLAUDE_CODE_CHILD_SESSION" {
			return "1"
		}
		return ""
	}
	ancestor := notTerminal()
	ancestor.Processes = approveTree{parent: []string{"/usr/local/bin/claude", "-p"}}
	unreadable := notTerminal()
	unreadable.Parent = 7 // approveTree knows pid 100 only
	callers := map[string]tty.Inputs{"marker": marker, "ancestor": ancestor, "unreadable tree": unreadable}
	for name, in := range callers {
		code, _, errs := guardApplyAs(t, in, true, "--client", "claude-code", "--yes")
		if code != cli.ExitUsage || !strings.Contains(errs, refusal) {
			t.Errorf("apply, %s: exit %d, stderr %q; want 2 and the refusal", name, code, errs)
		}
		if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) || applied(t, dir) {
			t.Fatalf("apply, %s: the settings changed", name)
		}
	}
	if code, _, errs := guardApplyAs(t, notTerminal(), true, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("root with --yes: exit %d; stderr:\n%s", code, errs)
	}
	installed, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range callers {
		code, _, errs := guardRemoveAs(t, in, true, "--yes", "--client", "claude-code", "--scope", "user")
		if code != cli.ExitUsage || !strings.Contains(errs, refusal) {
			t.Errorf("remove, %s: exit %d, stderr %q; want 2 and the refusal", name, code, errs)
		}
		if got, _ := os.ReadFile(settings); !bytes.Equal(got, installed) || !applied(t, dir) {
			t.Fatalf("remove, %s: the settings changed", name)
		}
	}
}
