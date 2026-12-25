// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// TestOperandPassWired invokes the binary with a permissive policy. Only the
// built-in rules can deny these commands; the test does not classify or mark them.
func TestOperandPassWired(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	f.write("policy.yaml", []byte(`version: 1
name: acme
mode: enforce
rules:
  - {id: allow-shell, when: {kind: shell}, then: auto, reason: "Local shell"}
`))
	for _, tc := range []struct{ tool, command, rule string }{
		{"Bash", "ln H/policy.yaml /tmp/p", "builtin/guard-state"},
		{"Bash", "cp H/policy.yaml /tmp/p", "builtin/guard-state"},
		{"Bash", "git -C H checkout .", "builtin/guard-state"},
		{"PowerShell", "Copy-Item H/policy.yaml /tmp/p", "builtin/guard-state"},
		{"PowerShell", `cmd /c "copy H/policy.yaml /tmp/p"`, "builtin/guard-state"},
		{"PowerShell", `cmd /c "copy /Y 'x H/policy.yaml'"`, "builtin/guard-unresolved-operand"},
		{"Bash", "deploy-tool -cH/policy.yaml", "builtin/guard-state"},
		{"PowerShell", "deploy-tool -cH/policy.yaml", "builtin/guard-state"},
		{"PowerShell", "Copy-Item /tmp/p -Destination:H/policy.yaml", "builtin/guard-state"},
		{"Bash", "grep -r . H", "builtin/guard-files-read-state-tree"},
		{"Bash", "cat H/*.yaml", "builtin/guard-unresolved-operand"},
		{"PowerShell", "Set-Location H/..; Copy-Item /tmp/p " + filepath.Base(f.home) + "/policy.yaml", "builtin/guard-unresolved-operand"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			command := strings.ReplaceAll(tc.command, "H", filepath.ToSlash(f.home))
			raw := bytes.Replace(f.payload(command), []byte(`"tool_name":"Bash"`), []byte(`"tool_name":"`+tc.tool+`"`), 1)
			before := len(f.records("guard.decision"))
			denyReason(t, f.run("", raw))
			records := f.records("guard.decision")
			if len(records) != before+1 {
				t.Fatalf("got %d decisions, want %d", len(records), before+1)
			}
			if got := records[before]; got["decision"] != "blocked" || got["rule_id"] != tc.rule {
				t.Errorf("decision=%v rule=%v, want blocked by %s", got["decision"], got["rule_id"], tc.rule)
			}
		})
	}
}

// TestUnguardedEnvironmentWired: SEC-38. The hook itself, not only the conformance vectors, blocks an agent client
// started with the environment equivalent of an unguarded flag, in each form an assignment takes. The same clients
// without the variable are not matched by the rule, so it is the assignment that blocks.
func TestUnguardedEnvironmentWired(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	f.write("policy.yaml", []byte(`version: 1
name: acme
mode: enforce
rules:
  - {id: allow-shell, when: {kind: shell}, then: auto, reason: "Local shell"}
`))
	const rule = "builtin/unguarded-agent"
	for _, tc := range []struct {
		command string
		blocked bool
	}{
		{"CLAUDE_CODE_SIMPLE=1 claude -p x", true},
		{"env CODEX_HOME=/tmp/c codex exec x", true},
		{"export CURSOR_CONFIG_DIR=/tmp/c; cursor-agent -p x", true},
		{"claude -p x", false},
		{"codex exec x", false},
		{"cursor-agent -p x", false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			before := len(f.records("guard.decision"))
			out := f.run("", f.payload(tc.command))
			if tc.blocked {
				denyReason(t, out)
			}
			records := f.records("guard.decision")
			if len(records) != before+1 {
				t.Fatalf("got %d decisions, want %d", len(records), before+1)
			}
			got := records[before]
			if hit := got["decision"] == "blocked" && got["rule_id"] == rule; hit != tc.blocked {
				t.Errorf("decision=%v rule=%v, want blocked by %s: %v", got["decision"], got["rule_id"], rule, tc.blocked)
			}
		})
	}
}
