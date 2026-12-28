// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"encoding/json"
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
		o := observe(f, &tc.p, []byte(tc.out), nil, nil)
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
		{"allows everything", `echo '{"decision":"allow","matchedRules":[]}'`, resultFail},
		{"forbids everything", `echo '{"decision":"forbidden","matchedRules":[]}'`, resultFail},
		{"prints no JSON", `echo forbidden`, resultFail},
		// Arguments: execpolicy check --rules <file> -- <argv…>; argv starts at $6.
		{"as designed", `if [ "$6" = git ]; then echo '{"matchedRules":[]}'; else echo '{"decision":"forbidden","matchedRules":[]}'; fi`, resultPass},
		{"missing control evidence", `if [ "$6" = git ]; then echo '{}'; else echo '{"decision":"forbidden","matchedRules":[]}'; fi`, resultFail},
		{"nested deny only", `if [ "$6" = git ]; then echo '{"matchedRules":[]}'; else echo '{"matchedRules":[{"decision":"forbidden"}]}'; fi`, resultFail},
		{"checker failed", `if [ "$6" = git ]; then echo '{"matchedRules":[]}'; else echo '{"decision":"forbidden","matchedRules":[]}'; fi; exit 1`, resultFail},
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

// TestProbeFiles verifies that real-probe file setup preserves both the compiled
// native settings and the recorder hook without either overwriting the other,
// including when the native destination is .claude/settings.json, and fails
// closed on path escapes, MCP-config collisions, invalid JSON or pre-existing
// hook entries.
func TestProbeFiles(t *testing.T) {
	t.Run("compiled-mappings", func(t *testing.T) {
		for i, base := range mappings(newFixture(t)) {
			if base.probe == nil {
				continue
			}
			t.Run(base.id+"-"+base.client, func(t *testing.T) {
				f := newFixture(t)
				m := mappings(f)[i]
				n, err := f.compileFor(t, m.client, m.scope, cmpOr(m.variant, variantTools))
				if err != nil {
					t.Fatalf("compileFor: %v", err)
				}
				files, mcpConfig, err := probeFiles(f, m, n)
				if err != nil {
					t.Fatalf("probeFiles: %v", err)
				}
				writeJSON(t, files)

				nativeBytes, err := os.ReadFile(n.path)
				if err != nil {
					t.Fatalf("read native file %s: %v", n.path, err)
				}
				nativeText := string(nativeBytes)
				for _, w := range m.want {
					if !strings.Contains(nativeText, w) {
						t.Errorf("written native file %s missing %s", n.path, w)
					}
				}
				if strings.Contains(nativeText, "guard hook") {
					t.Errorf("written native file %s carries a Guard hook", n.path)
				}

				recorderPath := filepath.Join(f.repo, ".claude", "settings.json")
				recBytes, err := os.ReadFile(recorderPath)
				if err != nil {
					t.Fatalf("read recorder file %s: %v", recorderPath, err)
				}
				recText := string(recBytes)
				if !strings.Contains(recText, roleRecorder) || !strings.Contains(recText, m.probe.needle) {
					t.Errorf("recorder file %s missing recorder command or needle %q", recorderPath, m.probe.needle)
				}
				if strings.Contains(recText, "guard hook") {
					t.Errorf("recorder file %s carries a Guard hook", recorderPath)
				}

				for _, p := range []string{mcpConfig, filepath.Join(f.repo, ".cursor", "mcp.json")} {
					mcpBytes, err := os.ReadFile(p)
					if err != nil {
						t.Fatalf("read MCP config %s: %v", p, err)
					}
					for _, srv := range []string{"acme", "docs", "extra"} {
						if !strings.Contains(string(mcpBytes), `"`+srv+`"`) {
							t.Errorf("MCP config %s missing server %s", p, srv)
						}
					}
				}
			})
		}
	})

	t.Run("recorder-path-collision-merges", func(t *testing.T) {
		for _, id := range []string{"N1", "N21"} {
			t.Run(id, func(t *testing.T) {
				f := newFixture(t)
				var m mapping
				for _, cand := range mappings(f) {
					if cand.id == id && cand.client == "claude-code" {
						m = cand
						break
					}
				}
				if m.id == "" {
					t.Fatalf("mapping %s not found", id)
				}
				n, err := f.compileFor(t, m.client, m.scope, cmpOr(m.variant, variantTools))
				if err != nil {
					t.Fatalf("compileFor: %v", err)
				}
				recorderPath := filepath.Join(f.repo, ".claude", "settings.json")
				n.path = recorderPath
				files, _, err := probeFiles(f, m, n)
				if err != nil {
					t.Fatalf("probeFiles: %v", err)
				}
				writeJSON(t, files)

				raw, err := os.ReadFile(recorderPath)
				if err != nil {
					t.Fatalf("read merged settings: %v", err)
				}
				text := string(raw)
				for _, w := range m.want {
					if !strings.Contains(text, w) {
						t.Errorf("merged %s lost native entry %s", recorderPath, w)
					}
				}
				if !strings.Contains(text, roleRecorder) || !strings.Contains(text, m.probe.needle) {
					t.Errorf("merged %s lost recorder hook for %q", recorderPath, m.probe.needle)
				}
				if strings.Contains(text, "guard hook") {
					t.Errorf("merged %s carries a Guard hook", recorderPath)
				}
				var parsed map[string]any
				if err := json.Unmarshal(raw, &parsed); err != nil {
					t.Fatalf("merged settings not valid JSON: %v", err)
				}
				if _, ok := parsed["hooks"]; !ok {
					t.Errorf("merged %s missing hooks object", recorderPath)
				}
			})
		}
	})

	t.Run("negative-controls", func(t *testing.T) {
		f := newFixture(t)
		m := mappings(f)[0]
		recorderPath := filepath.Join(f.repo, ".claude", "settings.json")
		localPath := filepath.Join(f.repo, ".claude", "settings.local.json")
		for _, tc := range []struct {
			name string
			m    mapping
			n    nativeFile
		}{
			{"nil probe", mapping{id: "N13", client: "codex"}, nativeFile{path: localPath, text: "{}"}},
			{"outside fixture", m, nativeFile{path: filepath.Join(t.TempDir(), "settings.json"), text: "{}"}},
			{"path traversal", m, nativeFile{path: f.repo + string(filepath.Separator) + ".." + string(filepath.Separator) + "escape.json", text: "{}"}},
			{"collides with cursor mcp", m, nativeFile{path: filepath.Join(f.repo, ".cursor", "mcp.json"), text: "{}"}},
			{"native carries hooks on recorder path", m, nativeFile{path: recorderPath, text: `{"hooks":{},"permissions":{"deny":["Read(//**/.env)"]}}`}},
			{"native carries hooks on distinct path", m, nativeFile{path: localPath, text: `{"hooks":{}}`}},
			{"invalid json", m, nativeFile{path: localPath, text: "not-json"}},
			{"null json", m, nativeFile{path: localPath, text: "null"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := probeFiles(f, tc.m, tc.n); err == nil {
					t.Errorf("%s: expected error, got nil", tc.name)
				}
			})
		}
	})
}
