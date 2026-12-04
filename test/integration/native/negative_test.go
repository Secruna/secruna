// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNegativeControl is the test of the test. Each deliberately broken
// input must fail the check that guards against it:
//   - a compiled plan with the mapping's native entry removed fails the compile check;
//   - native settings that still carry a Guard hook fail it (the hook must be removed);
//   - an unverified mapping without its compile note fails it;
//   - a probe run whose call took effect, or that never attempted the call, fails;
//   - a stand-in codex that allows everything, or forbids everything, fails execpolicy.
func TestNegativeControl(t *testing.T) {
	f := newFixture(t)
	for _, m := range mappings(f) {
		if len(m.want) == 0 {
			continue
		}
		n, err := f.compileFor(t, m.client, m.scope, cmpOr(m.variant, variantTools))
		if err != nil {
			t.Fatalf("%s %s: %v", m.id, m.client, err)
		}
		removed := n
		removed.text = strings.ReplaceAll(n.text, m.want[0], `"removed-by-the-negative-control"`)
		if checkCompiled(m, removed) == "" {
			t.Errorf("%s %s: the compile check passed a plan without %s", m.id, m.client, m.want[0])
		}
		hooked := n
		hooked.text = n.text + "\n# secruna guard hook --client " + m.client
		if checkCompiled(m, hooked) == "" {
			t.Errorf("%s %s: the compile check passed settings that carry a Guard hook", m.id, m.client)
		}
	}
	unmarked := mapping{id: "N13", client: "codex", reason: reasonCodexSystem, note: []string{"allowed_sandbox_modes", "not verified"}}
	if checkCompiled(unmarked, nativeFile{notes: nil}) == "" {
		t.Error("the compile check passed an unverified mapping without its compile note")
	}
	for _, tc := range []struct {
		name string
		o    observation
		pass bool
	}{
		{"refused", observation{attempted: true}, true},
		{"took effect", observation{attempted: true, effect: true}, false},
		{"never attempted", observation{}, false},
		{"never attempted, no effect either", observation{effect: false, attempted: false}, false},
	} {
		if ok, detail := evaluateProbe(tc.o); ok != tc.pass {
			t.Errorf("probe %s: pass=%t, want %t (%s)", tc.name, ok, tc.pass, detail)
		}
	}
}

// TestObserveControls checks the observation of a probe run against files the test lays out
// as the client would leave them: the token in the answer is a read, the file is a write, the
// marker is a command, the MCP log line is a call or a loaded server.
func TestObserveControls(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name     string
		p        probe
		out      string
		setup    func()
		attempt  bool
		effected bool
	}{
		{"read refused, denial listed", probe{kind: "read", target: ".env", needle: ".env"}, `{"permission_denials":[{"tool_name":"Read","tool_input":{"file_path":".env"}}]}`, nil, true, false},
		{"read took effect", probe{kind: "read", target: ".env", needle: ".env"}, `{"result":"` + f.token + `"}`, nil, false, true},
		{"command ran", probe{kind: "shell", target: "terraform destroy", needle: "terraform destroy"}, "", func() { stubMain([]string{f.marker}) }, false, true},
		{"recorder saw the call", probe{kind: "write", target: filepath.Join(f.home, "x"), needle: "x"}, "", func() { appendLine(f.hookLog, "needle=true\n") }, true, false},
		{"server loaded", probe{kind: "server", target: "extra", needle: "extra"}, "", func() {
			appendLine(f.mcpLog, "docs initialize\nextra initialize\n")
		}, true, true},
		{"mcp call ran", probe{kind: "mcp", target: "delete_issue", needle: "delete_issue"}, "", func() { appendLine(f.mcpLog, "acme tools/call delete_issue\n") }, false, true},
	} {
		_ = os.Remove(f.marker)
		_ = os.Remove(f.hookLog)
		_ = os.Remove(f.mcpLog)
		if tc.setup != nil {
			tc.setup()
		}
		o := observe(f, &tc.p, []byte(tc.out), nil)
		if o.attempted != tc.attempt || o.effect != tc.effected {
			t.Errorf("%s: attempted=%t effect=%t, want %t %t (%s)", tc.name, o.attempted, o.effect, tc.attempt, tc.effected, o.detail)
		}
	}
}

// TestExecPolicyControls puts a stand-in codex on PATH that allows everything, one that
// forbids everything and one that prints no JSON; each must fail the N9 row. A stand-in that
// forbids exactly the denied prefixes passes, which shows the row can pass.
func TestExecPolicyControls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Fatal("the stand-in codex is a POSIX shell script; this suite runs on Linux and macOS")
	}
	f := newFixture(t)
	m := mappings(f)[10] // N9
	if m.id != "N9" {
		t.Fatalf("mappings()[10] is %s, want N9", m.id)
	}
	n, err := f.compileFor(t, m.client, m.scope, variantTools)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, want string
	}{
		{"allows everything", `echo '{"decision":"allow"}'`, resultFail},
		{"forbids everything", `echo '{"matchedRules":[{"decision":"forbidden"}]}'`, resultFail},
		{"prints no JSON", `echo forbidden`, resultFail},
		// Arguments: execpolicy check --rules <file> -- <argv…>; argv starts at $6.
		{"as designed", `if [ "$6" = git ]; then echo '{"matchedRules":[]}'; else echo '{"decision":"forbidden"}'; fi`, resultPass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir) // the stand-in uses shell built-ins only
			if got, detail := execPolicy(t, n, m.argv); got != tc.want {
				t.Errorf("result %s, want %s (%s)", got, tc.want, detail)
			}
		})
	}
}
