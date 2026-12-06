// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// TestGuardQuickstartApplyChild is guard apply as the child process of
// TestGuardQuickstartSteps: a copy of this test binary named secruna, so that the hook it
// registers names a binary called secruna, as an installed one does. The caller check sees a
// person at a terminal who types the code back (typist). In the test binary under its own
// name it does nothing.
func TestGuardQuickstartApplyChild(t *testing.T) {
	if self, err := os.Executable(); err != nil || filepath.Base(self) != "secruna" {
		return
	}
	code := cli.Run(cli.WithCaller(t.Context(), typist(&codeTerm{}), false), []string{"guard", "apply"}, os.Stdout, os.Stderr, cli.Build{Version: "0.1.0"})
	os.Exit(code)
}

// TestGuardQuickstartSteps runs every step of docs/guard/quickstart.md, in document order, on
// a fixture home with a stand-in claude, and requires exit 0 from each. It needs no
// pseudo-terminal: guard apply confirms through the caller seam of the package's tests. The
// docs test of the quick start (docs/guard/quickstart_test.go) runs the same steps with guard
// apply on a real pseudo-terminal.
func TestGuardQuickstartSteps(t *testing.T) {
	bin := buildBinary(t)
	applyBin := copyTestBinary(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	user, repo, path := filepath.Join(dir, "user"), filepath.Join(dir, "repo"), filepath.Join(dir, "bin")
	for _, d := range []string{user, filepath.Join(repo, ".git"), path} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script(t, filepath.Join(path, "claude"), "echo '2.1.330 (Claude Code)'\n")
	env := []string{"HOME=" + user, "PATH=" + path}
	run := func(name, stdin string, args ...string) (int, string) {
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir, cmd.Env = repo, env
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	payload := `{"session_id":"docs-quickstart","transcript_path":null,"cwd":` + strconv.Quote(repo) +
		`,"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash",` +
		`"tool_input":{"command":"git status","description":"quick start"},"tool_use_id":"toolu_docs_01"}`
	policy := filepath.Join(user, ".secruna", "policy.yaml")
	for _, s := range quickstartSteps(t) {
		var exit int
		var out string
		switch {
		case s.marker == "set mode enforce":
			data, err := os.ReadFile(policy)
			if err != nil {
				t.Fatal(err)
			}
			const expect = "expect: { decision: blocked, rule: default/shell.outbound, enforced: false }"
			if !bytes.Contains(data, []byte("\nmode: observe\n")) || !bytes.Contains(data, []byte(expect)) {
				t.Fatal("the policy written by guard init lacks the line mode: observe or the observe-mode test")
			}
			data = bytes.Replace(data, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1)
			data = bytes.Replace(data, []byte(expect), []byte(strings.Replace(expect, "false", "true", 1)), 1)
			if err := os.WriteFile(policy, data, 0o600); err != nil { //nolint:gosec // G703: the fixture policy under t.TempDir
				t.Fatal(err)
			}
			continue
		case s.marker == "agent tool call":
			exit, out = run(bin, payload, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", filepath.Join(user, ".secruna"))
		case slices.Equal(s.args, []string{"guard", "apply"}):
			exit, out = run(applyBin, "", "-test.run=^TestGuardQuickstartApplyChild$")
		default:
			exit, out = run(bin, "", s.args...)
		}
		if exit != 0 {
			t.Fatalf("quickstart.md:%d: %s exited %d:\n%s", s.line, s.String(), exit, out)
		}
		t.Logf("quickstart.md:%d: %s: exit 0", s.line, s.String())
	}
	applied, err := os.ReadFile(filepath.Join(user, ".secruna", "state", "applied.json"))
	if err != nil || !bytes.Contains(applied, []byte(`"mode":"enforce"`)) && !bytes.Contains(applied, []byte(`"mode": "enforce"`)) {
		t.Fatalf("after the quick start the manifest does not record enforce (%v):\n%s", err, applied)
	}
}

// quickstartStep is one "$ secruna …" line of a console block of quickstart.md (args, after
// "secruna"), or one docs-test marker outside them.
type quickstartStep struct {
	line   int
	args   []string
	marker string
}

func (s quickstartStep) String() string {
	if s.marker != "" {
		return s.marker
	}
	return "secruna " + strings.Join(s.args, " ")
}

func quickstartSteps(t *testing.T) []quickstartStep {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "guard", "quickstart.md"))
	if err != nil {
		t.Fatal(err)
	}
	var out []quickstartStep
	inConsole := false
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "```"):
			inConsole = !inConsole && trimmed == "```console"
		case inConsole && strings.HasPrefix(trimmed, "$ secruna "):
			out = append(out, quickstartStep{line: i + 1, args: strings.Fields(strings.TrimPrefix(trimmed, "$ secruna "))})
		case inConsole && strings.HasPrefix(trimmed, "$ "):
			t.Fatalf("quickstart.md:%d: a console line runs a program other than secruna", i+1)
		case !inConsole && strings.HasPrefix(trimmed, "<!-- docs-test: ") && strings.HasSuffix(trimmed, " -->"):
			m := strings.TrimSuffix(strings.TrimPrefix(trimmed, "<!-- docs-test: "), " -->")
			if m != "set mode enforce" && m != "agent tool call" {
				t.Fatalf("quickstart.md:%d: unknown docs-test marker %q", i+1, m)
			}
			out = append(out, quickstartStep{line: i + 1, marker: m})
		}
	}
	if len(out) < 13 {
		t.Fatalf("quickstart.md has %d steps, want at least 13", len(out))
	}
	return out
}

// copyTestBinary copies this test binary to a new directory under the name secruna.
func copyTestBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(bin, data, 0o700); err != nil { //nolint:gosec // G306: an executable under t.TempDir
		t.Fatal(err)
	}
	return bin
}
