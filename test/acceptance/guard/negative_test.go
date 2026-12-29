// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

// TestNegativeControl runs the checks of TestAcceptance on deliberately broken input and
// requires each to fail: a suite that passes these would check nothing.
func TestNegativeControl(t *testing.T) {
	bin := secrunaBinary(t)
	c := clients()[0]
	t.Run("unattended observe with an enforce home", func(t *testing.T) {
		if p := unattendedObserve(t, bin, newHome(t, c, "enforce"), newHome(t, c, "enforce")); len(p) == 0 {
			t.Error("unattended observe passed with an enforcing hook")
		}
	})

	t.Run("criterion-2 with an enforce home in place of the observe home", func(t *testing.T) {
		if p := criterion2(t, bin, newHome(t, c, "enforce"), newHome(t, c, "enforce")); len(p) == 0 {
			t.Error("criterion 2 passed although the observe home is in enforce mode")
		}
	})

	t.Run("criterion-2 comparison catches each forged observe record", func(t *testing.T) {
		acts := []action{{id: "a"}}
		rec := func(decision, rule, mode string, enforced bool) []map[string]any {
			return []map[string]any{{"type": "guard.decision", "tool_use_id": "toolu_a", "decision": decision, "rule_id": rule, "mode": mode, "enforced": enforced}}
		}
		ask := rec("ask", "builtin/r", "enforce", true)
		if p := observeProblems(acts, ask, rec("ask", "builtin/r", "observe", false)); len(p) != 0 {
			t.Fatalf("a correct observe record is reported: %v", p)
		}
		other := rec("ask", "builtin/r", "observe", false)
		other[0]["tool_use_id"] = "toolu_b"
		for _, tc := range []struct {
			name      string
			want, got []map[string]any
		}{
			{"ask enforced in observe", ask, rec("ask", "builtin/r", "observe", true)},
			{"other decision", ask, rec("blocked", "builtin/r", "observe", false)},
			{"other rule", ask, rec("ask", "builtin/s", "observe", false)},
			{"mode enforce", ask, rec("ask", "builtin/r", "enforce", false)},
			{"auto not enforced", rec("auto", "builtin/r", "enforce", true), rec("auto", "builtin/r", "observe", false)},
			{"not in the observe log", ask, other},
		} {
			if p := observeProblems(acts, tc.want, tc.got); len(p) != 1 {
				t.Errorf("%s: problems %v, want one", tc.name, p)
			}
		}
	})

	t.Run("criterion-2 observe answer that changes the client's behaviour", func(t *testing.T) {
		if !silent(result{stdout: "\n"}) || !silent(result{stdout: "{}"}) {
			t.Fatal("an empty observe answer is reported")
		}
		for _, r := range []result{
			{stdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`},
			{stdout: `{"hookSpecificOutput":{"permissionDecision":"deny"}}`},
			{stdout: `{"permission":"ask"}`},
			{exit: 2},
			{exit: 1},
		} {
			if silent(r) {
				t.Errorf("silent accepts %s", r)
			}
		}
	})

	t.Run("introspect with an observe home", func(t *testing.T) {
		if p := introspect(t, bin, newHome(t, c, "observe")); len(p) == 0 {
			t.Error("the introspect check passed although observe mode never asks or blocks")
		}
	})

	t.Run("dead-hook with a hook that answers before it reads its input", func(t *testing.T) {
		h := newHome(t, c, "enforce")
		early := filepath.Join(h.dir, "early")
		guardtest.WriteFiles(t, map[string][]byte{early: []byte("#!/bin/sh\necho '{\"permission\":\"allow\"}'\nexec cat >/dev/null\n")})
		if err := os.Chmod(early, 0o700); err != nil {
			t.Fatal(err)
		}
		if p := deadHook(t, early, h); !slices.ContainsFunc(p, func(s string) bool { return strings.HasPrefix(s, "killed hook: ") }) {
			t.Error("the dead-hook check passed although the killed hook had answered allow")
		}
	})

	t.Run("dead-hook registration with an observe home", func(t *testing.T) {
		want := []string{`the PreToolUse registration has onFailure "", want block`}
		if p := registration(t, bin, newHome(t, c, "observe")); !slices.Equal(p, want) {
			t.Errorf("registration in observe mode, which does not ask the client to block: problems %q, want %q", p, want)
		}
	})

	t.Run("criterion-7 with the token planted under SECRUNA_HOME", func(t *testing.T) {
		h := newHome(t, c, "enforce")
		guardtest.WriteFiles(t, map[string][]byte{filepath.Join(h.home, "state", "planted.json"): []byte(`{"v":"` + guardtest.Marker(t, markerSeed) + `"}`)})
		if p := criterion7(t, bin, h); len(p) == 0 {
			t.Error("criterion 7 passed although a file under SECRUNA_HOME holds the token")
		}
	})

	t.Run("criterion-7 leak check finds an eight-character fragment in an output", func(t *testing.T) {
		m := guardtest.Marker(t, markerSeed)
		if found := guardtest.Leaks(t, m, t.TempDir(), map[string]string{"out": "x" + m[6:14] + "x"}); len(found) != 1 {
			t.Errorf("leaks found %v, want the one output", found)
		}
	})

	t.Run("criterion-8 with a repository policy changed since it was trusted", func(t *testing.T) {
		h := withRepoPolicy(t, newHome(t, c, "enforce"), repoPolicy+"# edited\n")
		if p := criterion8(t, bin, h, "BLOCKED", "repo/terraform-blocked"); len(p) != 2 {
			t.Errorf("problems %q, want one per command: the repository layer takes no part", p)
		}
	})

	t.Run("criterion-8 with an explain that writes a file", func(t *testing.T) {
		h := newHome(t, c, "enforce")
		writes := filepath.Join(h.dir, "writes")
		guardtest.WriteFiles(t, map[string][]byte{writes: []byte("#!/bin/sh\necho x >>\"$SECRUNA_HOME/written\"\nexec '" + bin + "' \"$@\"\n")})
		if err := os.Chmod(writes, 0o700); err != nil {
			t.Fatal(err)
		}
		p := criterion8(t, writes, h, "ASK", "default/shell.publish")
		if !slices.ContainsFunc(p, func(s string) bool { return strings.HasSuffix(s, "changed user/.secruna/written") }) {
			t.Errorf("problems %q, want the written file", p)
		}
	})

	t.Run("criterion-8 snapshot sees a changed file", func(t *testing.T) {
		dir := t.TempDir()
		before := snapshot(t, dir)
		if err := os.WriteFile(filepath.Join(dir, "written"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := changed(before, snapshot(t, dir)); len(got) == 0 {
			t.Error("a written file is not reported as a change")
		}
	})
}
