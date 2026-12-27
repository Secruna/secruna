// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

// TestClassifyPolicyThroughBinary: guard explain, guard apply and the hook of the built binary
// accept a policy whose classify entries lower no built-in class, and refuse one that lowers a
// built-in publish or outbound class without allow_classify_downgrade (guard-classification
// §6.8 rule 2, policy-language C.6). An accepted policy allows git status, so a blocked
// git status is the refusal of the policy.
func TestClassifyPolicyThroughBinary(t *testing.T) {
	bin := build(t, nil)
	const head = "version: 1\nname: acme-test\nmode: enforce\nclassify:\n"
	for _, tc := range []struct {
		name, classify string
		valid          bool
	}{
		{"harmless entries", "  - {program: acme-lint, class: local}\n  - {program: make, subcommand: ship, class: publish}\n", true},
		{"git push as local", "  - {program: git, subcommand: push, class: local}\n", false},
		{"git send-email as local", "  - {program: git, subcommand: send-email, class: local}\n", false},
		{"git push by path", "  - {program: ./bin/git, subcommand: push, class: local}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRedactionRun(t, "unused", "enforce")
			guardtest.WriteFiles(t, map[string][]byte{filepath.Join(r.home, "policy.yaml"): []byte(head + tc.classify)})

			payload, err := json.Marshal(map[string]any{
				"session_id": "s-1", "transcript_path": filepath.Join(r.user, "t.jsonl"), "cwd": r.repo, "permission_mode": "default",
				"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "toolu_1", "tool_input": map[string]any{"command": "git status"},
			})
			if err != nil {
				t.Fatal(err)
			}
			code, out := r.exec(t, false, payload, bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", r.home)
			_, log := r.exec(t, false, nil, bin, "guard", "log", "--json")
			decided := strings.Contains(log, `"default/shell.read"`)
			if tc.valid && (code != 0 || !decided || strings.Contains(out, "BLOCKED")) {
				t.Errorf("hook: exit %d, output %q, log %q; want git status allowed by default/shell.read", code, out, log)
			}
			if !tc.valid && (decided || !strings.Contains(out, "BLOCKED")) {
				t.Errorf("hook: exit %d, output %q, log %q; want git status blocked without a decision", code, out, log)
			}

			code, out = r.exec(t, false, nil, bin, "guard", "explain", "--shell", "git status")
			if (code == 0) != tc.valid || strings.Contains(out, "policy_invalid") == tc.valid {
				t.Errorf("explain: exit %d, output %q; want valid %v", code, out, tc.valid)
			}

			// A first install: apply compiles the policy file of the home.
			if err := os.Remove(filepath.Join(r.home, "state", "applied.json")); err != nil {
				t.Fatal(err)
			}
			code, out = r.exec(t, false, nil, bin, "guard", "apply", "--dry-run", "--client", "claude-code")
			if (code == 0) != tc.valid || strings.Contains(out, "does not validate") == tc.valid {
				t.Errorf("apply --dry-run: exit %d, output %q; want valid %v", code, out, tc.valid)
			}
		})
	}
}

// TestClassifyPolicyDecides: the classify entries of a policy decide in the hook and in guard
// explain of the built binary (guard-classification §6.8): an entry gives an unknown program
// the class local, raises a built-in local command to publish, and leaves every other command
// its built-in class. Without the entries the same commands decide otherwise.
func TestClassifyPolicyDecides(t *testing.T) {
	bin := build(t, nil)
	const (
		plain   = "version: 1\nname: acme-test\nmode: enforce\n"
		entries = plain + "classify:\n  - {program: acme-lint, class: local}\n  - {program: make, subcommand: ship, class: publish}\n"
	)
	type want struct{ command, class, decision string }
	policies := map[string][]want{
		plain: {
			{"acme-lint run", "unknown", "ask"},
			{"make ship", "local", "auto"},
			{"git push origin main", "publish", "ask"},
		},
		entries: {
			{"acme-lint run", "local", "auto"},
			{"make ship", "publish", "ask"},
			{"acme-lint run && make ship", "publish", "ask"},
			{"acme-lint run && acme-other", "unknown", "ask"},
			{"git push origin main", "publish", "ask"},
		},
	}
	names := map[string]string{plain: "without entries", entries: "with entries"}
	for _, text := range []string{plain, entries} {
		t.Run(names[text], func(t *testing.T) {
			r := newRedactionRun(t, "unused", "enforce")
			guardtest.WriteFiles(t, map[string][]byte{filepath.Join(r.home, "policy.yaml"): []byte(text)})
			for i, w := range policies[text] {
				payload, err := json.Marshal(map[string]any{
					"session_id": "s-1", "transcript_path": filepath.Join(r.user, "t.jsonl"), "cwd": r.repo, "permission_mode": "default",
					"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": fmt.Sprintf("toolu_%d", i), "tool_input": map[string]any{"command": w.command},
				})
				if err != nil {
					t.Fatal(err)
				}
				code, out := r.exec(t, false, payload, bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", r.home)
				if asked := code != 0 || strings.TrimSpace(out) != ""; asked != (w.decision == "ask") {
					t.Errorf("hook %q: exit %d, output %q; want %s", w.command, code, out, w.decision)
				}
				rule := "default/shell." + w.class
				if _, log := r.exec(t, false, nil, bin, "guard", "log", "--json"); strings.Count(log, `"rule_id":"`+rule+`"`) == 0 {
					t.Errorf("hook %q: log %q; want a decision by %s", w.command, log, rule)
				}

				code, out = r.exec(t, false, nil, bin, "guard", "explain", "--client", "claude-code", "--format", "json", "--shell", w.command)
				var explained struct {
					Action   struct{ Shell struct{ Class string } }
					Decision struct {
						Decision string
						RuleID   string `json:"rule_id"`
					}
				}
				if err := json.Unmarshal([]byte(out), &explained); err != nil || code != 0 {
					t.Fatalf("explain %q: exit %d, output %q", w.command, code, out)
				}
				if got := (want{w.command, explained.Action.Shell.Class, explained.Decision.Decision}); got != w || explained.Decision.RuleID != rule {
					t.Errorf("explain = %+v by %s, want %+v by %s", got, explained.Decision.RuleID, w, rule)
				}
			}
		})
	}
}

// TestClassifyScopeDecides: the classify_scope of a policy decides in the hook and in guard explain
// of the built binary (guard-classification §6.2): a read root makes a read outside the repository a
// read, a writable root a write there no longer unknown, and a write into a read-only directory asks.
// A read_only directory that cannot be resolved makes both fail closed.
func TestClassifyScopeDecides(t *testing.T) {
	bin := build(t, nil)
	const plain = "version: 1\nname: acme-test\nmode: enforce\n"
	for _, tc := range []struct{ name, scope, command, class string }{
		{"read outside", "", "cat ~/acme-data/a.txt", "unknown"},
		{"read root", "{read_roots: [~/acme-data]}", "cat ~/acme-data/a.txt", "read"},
		{"write into a read root", "{read_roots: [~/acme-data]}", "cat go.mod > ~/acme-data/a.txt", "local"},
		{"writable root", "{writable: [~/acme-data]}", "cat go.mod > ~/acme-data/a.txt", "read"},
		{"write in the repository", "", "touch generated/a.txt", "local"},
		{"read-only directory", "{read_only: [REPO/generated]}", "touch generated/a.txt", "unknown"},
		{"read-only inside a writable root", "{writable: [~/acme-data], read_only: [~/acme-data/keep]}", "touch ~/acme-data/keep/a.txt", "unknown"},
		{"unresolved read root widens nothing", "{read_roots: [\"~/acme-*\"]}", "cat ~/acme-data/a.txt", "unknown"},
		{"unresolved read-only directory", "{read_only: [\"REPO/gen*\"]}", "git status", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRedactionRun(t, "unused", "enforce")
			text := plain
			if tc.scope != "" {
				text += "classify_scope: " + strings.ReplaceAll(tc.scope, "REPO", filepath.ToSlash(r.repo)) + "\n"
			}
			guardtest.WriteFiles(t, map[string][]byte{filepath.Join(r.home, "policy.yaml"): []byte(text)})
			payload, err := json.Marshal(map[string]any{
				"session_id": "s-1", "transcript_path": filepath.Join(r.user, "t.jsonl"), "cwd": r.repo, "permission_mode": "default",
				"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "toolu_1", "tool_input": map[string]any{"command": tc.command},
			})
			if err != nil {
				t.Fatal(err)
			}
			code, out := r.exec(t, false, payload, bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", r.home)
			_, log := r.exec(t, false, nil, bin, "guard", "log", "--json")
			ecode, explained := r.exec(t, false, nil, bin, "guard", "explain", "--client", "claude-code", "--format", "json", "--shell", tc.command)
			if tc.class == "" {
				if !strings.Contains(out, "BLOCKED") || ecode == 0 || !strings.Contains(explained, "policy_invalid") {
					t.Errorf("hook: exit %d, output %q; explain: exit %d, output %q; want both to fail closed", code, out, ecode, explained)
				}
				return
			}
			rule := `"rule_id":"default/shell.` + tc.class + `"`
			if !strings.Contains(log, rule) {
				t.Errorf("hook: exit %d, output %q, log %q; want a decision by %s", code, out, log, rule)
			}
			if ecode != 0 || !strings.Contains(strings.ReplaceAll(explained, " ", ""), rule) {
				t.Errorf("explain: exit %d, output %q; want a decision by %s", ecode, explained, rule)
			}
		})
	}
}
