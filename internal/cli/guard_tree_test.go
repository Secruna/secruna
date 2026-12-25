// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// runTree runs one command line through the command tree the binary builds (Run), as a caller
// whose standard streams are not terminals.
func runTree(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(t.Context(), args, &out, &errOut, Build{Version: "0.0.0-test"})
	return code, out.String(), errOut.String()
}

// explainHome is a fresh HOME with a user policy and an empty working directory, enough for
// guard explain to decide, under a path the display redaction keeps (see explainRoot).
func explainHome(t *testing.T) {
	t.Helper()
	home := filepath.Join(explainRoot(t), "home")
	for key, value := range map[string]string{
		"HOME": home, "USERPROFILE": home, "SECRUNA_HOME": filepath.Join(home, ".secruna"),
		"CLAUDE_CONFIG_DIR": filepath.Join(home, ".claude"), "CODEX_HOME": filepath.Join(home, ".codex"),
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	} {
		t.Setenv(key, value)
	}
	statusWrite(t, filepath.Join(home, ".secruna", "policy.yaml"), []byte("version: 1\nname: acme-test\nmode: enforce\n"))
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
}

// helpCommands are the names under "Available Commands:" of a help text.
func helpCommands(help string) []string {
	_, rest, ok := strings.Cut(help, "Available Commands:\n")
	if !ok {
		return nil
	}
	var names []string
	for line := range strings.Lines(rest) {
		fields := strings.Fields(line)
		if !strings.HasPrefix(line, "  ") || len(fields) == 0 {
			break
		}
		names = append(names, fields[0])
	}
	return names
}

// TestGuardHelpListsPrivacyCommands: secruna guard --help lists every guard command that
// PRIVACY.md has a row for, and no command without one. guard hook has a row but is dispatched
// by cmd/secruna before the command tree is built, so it is not part of the help.
func TestGuardHelpListsPrivacyCommands(t *testing.T) {
	raw, err := os.ReadFile("../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile("(?m)^\\| `secruna` \\| `secruna guard ([a-z]+)(?: ([a-z]+))?` \\|").FindAllStringSubmatch(string(raw), -1)
	sub := map[string][]string{}
	for _, r := range rows {
		if r[1] == "hook" {
			continue
		}
		if _, ok := sub[r[1]]; !ok {
			sub[r[1]] = nil
		}
		if r[2] != "" {
			sub[r[1]] = append(sub[r[1]], r[2])
		}
	}
	if len(sub) < 12 {
		t.Fatalf("PRIVACY.md guard rows: %v", sub)
	}
	code, out, errOut := runTree(t, "guard", "--help")
	if code != ExitOK {
		t.Fatalf("guard --help: exit %d, stderr %q", code, errOut)
	}
	shown := helpCommands(out)
	for name, children := range sub {
		if !slices.Contains(shown, name) {
			t.Errorf("guard --help does not list %s, which PRIVACY.md lists:\n%s", name, out)
		}
		if len(children) == 0 {
			continue
		}
		_, childHelp, _ := runTree(t, "guard", name, "--help")
		for _, c := range children {
			if !slices.Contains(helpCommands(childHelp), c) {
				t.Errorf("guard %s --help does not list %s:\n%s", name, c, childHelp)
			}
		}
	}
	for _, name := range shown {
		if _, ok := sub[name]; !ok && name != "help" {
			t.Errorf("guard --help lists %s, which PRIVACY.md does not list", name)
		}
	}
}

// TestGuardPersonCommandsRunFromTheTree: trust, pause, except add|list|remove and explain are
// reachable through the command tree. The commands that change state refuse a caller without a
// terminal with their own refusal (not the usage error of an unknown command); list and explain
// run.
func TestGuardPersonCommandsRunFromTheTree(t *testing.T) {
	explainHome(t)
	for _, tc := range []struct {
		args           []string
		code           int
		stdout, stderr string
	}{
		{[]string{"guard", "trust", "."}, ExitUsage, "", trustRefusal + "\n"},
		{[]string{"guard", "trust", "--revoke"}, ExitUsage, "", trustRefusal + "\n"},
		{[]string{"guard", "pause", "--for", "5m", "--reason", "Release rehearsal."}, ExitUsage, "", pauseRefusal + "\n"},
		{[]string{"guard", "pause", "--end"}, ExitUsage, "", pauseRefusal + "\n"},
		{[]string{
			"guard", "except", "add", "--rule", "system/no-fetch", "--when", "{kind: net_fetch}", "--then", "auto",
			"--reason", "Release rehearsal.", "--expires", "1999-12-10",
		}, ExitUsage, "", exceptRefusal + "\n"},
		{[]string{"guard", "except", "remove", "exc-0000abcd"}, ExitUsage, "", exceptRefusal + "\n"},
		{[]string{"guard", "except", "list"}, ExitOK, "No active exceptions.\n", ""},
	} {
		t.Run(strings.Join(tc.args[1:3], " "), func(t *testing.T) {
			code, out, errOut := runTree(t, tc.args...)
			if code != tc.code || out != tc.stdout || errOut != tc.stderr {
				t.Errorf("exit %d, stdout %q, stderr %q; want %d, %q, %q", code, out, errOut, tc.code, tc.stdout, tc.stderr)
			}
		})
	}
	t.Run("explain", func(t *testing.T) {
		code, out, errOut := runTree(t, "guard", "explain", "--shell", "ls")
		if code != ExitOK || out == "" || errOut != "" {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
}

// TestGuardReplayReachable: guard replay runs from the command tree. Help does not list it, because
// PRIVACY.md has no row of its own for it yet.
func TestGuardReplayReachable(t *testing.T) {
	explainHome(t)
	if code, out, errOut := runTree(t, "guard", "replay"); code != ExitUsage || out != "" || !strings.Contains(errOut, "--policy is required") {
		t.Errorf("without --policy: exit %d, stdout %q, stderr %q; want 2 and the refusal of replay", code, out, errOut)
	}
	next := filepath.Join(t.TempDir(), "next.yaml")
	statusWrite(t, next, []byte("version: 1\nname: next\nmode: enforce\n"))
	if code, out, errOut := runTree(t, "guard", "replay", "--policy", next); code != ExitOK || !strings.Contains(out, "Totals: 0 replayed") || errOut != "" {
		t.Errorf("empty log: exit %d, stdout %q, stderr %q; want 0 and the totals", code, out, errOut)
	}
	if _, help, _ := runTree(t, "guard", "--help"); slices.Contains(helpCommands(help), "replay") {
		t.Error("guard --help lists replay")
	}
}
