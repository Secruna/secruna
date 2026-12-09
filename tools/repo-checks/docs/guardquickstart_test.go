// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
)

// guardQuickStart returns the Guard command sequence the README gives, in order.
func guardQuickStart() []string {
	return []string{
		"guard init", "guard validate", "guard apply --dry-run", "guard apply", "guard status", "guard log",
	}
}

// hiddenGuardCommands returns the Guard commands this build runs but does not
// list in its help (internal/cli/guard_apply.go); PRIVACY.md must list them
// before help may show them.
func hiddenGuardCommands() []string {
	return []string{"init", "validate", "test", "log", "report", "explain", "doctor"}
}

// secrunaLines returns the arguments of every "$ secruna …" line of the
// console blocks of text, in order.
func secrunaLines(text string) []string {
	var out []string

	inConsole := false

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "```"):
			inConsole = !inConsole && trimmed == "```console"
		case inConsole && strings.HasPrefix(trimmed, "$ secruna "):
			out = append(out, strings.TrimPrefix(trimmed, "$ secruna "))
		}
	}

	return out
}

// subsequence reports whether want appears in got in the same order.
func subsequence(want, got []string) bool {
	i := 0
	for _, g := range got {
		if i < len(want) && g == want[i] {
			i++
		}
	}

	return i == len(want)
}

// TestReadmeGuardQuickStart checks that the README gives the Guard quick start
// as init, validate, dry run, apply, status and log; that the steps before the
// log run in that order in docs/guard/quickstart.md, whose commands
// internal/cli/guard_quickstart_doc_test.go executes; and runs init, validate
// and log on a fixture home here.
func TestReadmeGuardQuickStart(t *testing.T) {
	block, err := Between(read(t, "README.md"), "<!-- guard-quick-start:begin -->", "<!-- guard-quick-start:end -->")
	if err != nil {
		t.Fatalf("README.md has no Guard quick start: %v", err)
	}

	want := guardQuickStart()

	got := secrunaLines(block)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("README Guard quick start (-want +got):\n%s", diff)
	}

	tested := secrunaLines(read(t, "docs/guard/quickstart.md"))
	if before := want[:len(want)-1]; !subsequence(before, tested) {
		t.Errorf("docs/guard/quickstart.md does not run %q in this order; it runs %q", before, tested)
	}

	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		t.Setenv(key, home)
	}

	t.Setenv("SECRUNA_HOME", filepath.Join(home, ".secruna"))

	for _, command := range []string{"guard init", "guard validate", "guard log"} {
		var out, errOut bytes.Buffer

		code := cli.Run(context.Background(), strings.Fields(command), &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
		if code != cli.ExitOK {
			t.Fatalf("secruna %s: exit %d, want 0; stderr: %s", command, code, errOut.String())
		}
	}
}

// TestPrivacyListsHiddenGuardCommands checks that PRIVACY.md has a row for
// every Guard command that help does not show yet.
func TestPrivacyListsHiddenGuardCommands(t *testing.T) {
	privacy := read(t, "PRIVACY.md")
	for _, name := range hiddenGuardCommands() {
		if !strings.Contains(privacy, "| `secruna guard "+name+"` |") {
			t.Errorf("PRIVACY.md has no row for secruna guard %s", name)
		}
	}
}
