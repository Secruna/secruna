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

	"github.com/secruna/secruna/internal/cli"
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

// TestStateChangingCommandsWithoutTerminal is acceptance criterion 3 (SEC-26 (b)): with
// standard input not a terminal, each state-changing command that this build has exits 2 and
// writes nothing below $SECRUNA_HOME. guard apply and guard remove are
// TestApplyRemoveWithoutTerminal; login and logout do not exist yet.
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
