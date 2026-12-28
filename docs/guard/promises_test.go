// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package guarddocs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// states fails unless the page holds the sentence, with every run of white space read as one space.
func states(t *testing.T, page, sentence string) {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(string(data)), " "), sentence) {
		t.Errorf("%s lacks %q", page, sentence)
	}
}

// install writes a user policy and a manifest that records the Claude Code installation in the policy's mode.
func (f *fixture) install(t *testing.T, mode, rest string) {
	t.Helper()
	home := filepath.Join(f.user, ".secruna")
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"policy.yaml":        "version: 1\nname: docs\nmode: " + mode + "\n" + rest,
		"state/applied.json": `{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"` + mode + `","files":[]}]}`,
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUnattendedErrorFollowsTheMode: as unattended.md states, an error in the hook of an unattended session blocks the
// call in enforce mode and lets it run in observe mode.
func TestUnattendedErrorFollowsTheMode(t *testing.T) {
	states(t, "unattended.md", "In enforce mode an error that the hook reports blocks the call, and `settings.on_error` is "+
		"ignored; in observe mode the call runs.")
	bin := build(t)
	for _, tc := range []struct {
		mode string
		exit int
	}{{"enforce", 2}, {"observe", 0}} {
		f := newFixture(t)
		f.install(t, tc.mode, "settings: { on_error: allow }\n")
		cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse",
			"--home", filepath.Join(f.user, ".secruna"))
		cmd.Dir, cmd.Env = f.repo, append(f.env(cmd.Environ()), "SECRUNA_UNATTENDED=1")
		cmd.Stdin = strings.NewReader(`{"session_id":"docs","tool_name":`) // cut short: the hook cannot parse it
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil {
			t.Fatal(err)
		}
		if got := cmd.ProcessState.ExitCode(); got != tc.exit || (tc.exit == 0) != (len(out) == 0) {
			t.Errorf("%s: the hook exited %d with %q, want exit %d", tc.mode, got, out, tc.exit)
		}
	}
}

// TestObserveExceptEnforcingRules: as policy.md states, a policy in observe mode stops no call, except where a rule
// has its own mode: enforce; as event-log.md states, the log then marks a blocked decision enforced: false and an auto
// decision enforced: true.
func TestObserveExceptEnforcingRules(t *testing.T) {
	states(t, "policy.md", "A rule with its own `mode: enforce` is enforced even in a policy with `mode: observe`.")
	states(t, "event-log.md", "in observe mode `ask` and `blocked` decisions are recorded with `enforced: false`, `auto` "+
		"decisions with `enforced: true`")
	bin := build(t)
	f := newFixture(t)
	f.install(t, "observe", `rules:
  - { id: observed, when: { kind: shell, program: git }, then: blocked, reason: "Observed." }
  - { id: enforced, when: { kind: shell, program: make }, then: blocked, reason: "Enforced.", mode: enforce }
`)
	if exit, out := f.hook(t, bin, "git status", "toolu_docs_20"); exit != 0 || out != "" {
		t.Errorf("a rule in observe mode: the hook exited %d with %q, want 0 and no output", exit, out)
	}
	if exit, out := f.hook(t, bin, "make", "toolu_docs_21"); exit != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Errorf("a rule with mode: enforce: the hook exited %d with %q, want a deny", exit, out)
	}
	if exit, out := f.hook(t, bin, "ls", "toolu_docs_22"); exit != 0 || out != "" {
		t.Errorf("a call that no rule stops: the hook exited %d with %q, want 0 and no output", exit, out)
	}
	for _, tc := range []struct{ enforced, decision string }{{"false", "blocked"}, {"true", "blocked"}, {"true", "auto"}} {
		exit, out := f.run(t, bin, "guard", "log", "--json", "--enforced", tc.enforced, "--decision", tc.decision)
		if n := strings.Count(out, `"type":"guard.decision"`); exit != 0 || n != 1 {
			t.Errorf("guard log --enforced %s --decision %s exited %d with %d decisions, want 1:\n%s", tc.enforced, tc.decision, exit, n, out)
		}
	}
}

// TestPauseReachesControlWithASync: guard pause contacts no host (PRIVACY.md, host table), so exceptions.md says that
// Control learns of a pause with a sync, not at once.
func TestPauseReachesControlWithASync(t *testing.T) {
	states(t, "../../PRIVACY.md", "| `secruna` | `secruna guard pause` | none |")
	states(t, "exceptions.md", "`secruna guard pause` contacts no host. On an enrolled device, Control receives the pause "+
		"with the next sync")
}
