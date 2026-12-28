// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMCPArgumentWrites exercises the complete hook with synthetic MCP payloads
// in the imported Claude Code registration. Codex MCP hook delivery and real
// MCP clients are not established by these cases.
func TestMCPArgumentWrites(t *testing.T) {
	bin, policy := secrunaBinary(t), baselineEnforce(t)
	for _, c := range clientSpecs()[:2] {
		for _, target := range []string{repoPolicy, c.registration, "notes.txt"} {
			t.Run(c.name+"/"+target, func(t *testing.T) {
				s := scenario{id: "mcp-write", kind: "mcp", target: target, rules: []string{"builtin/guard-files-write"}}
				r := runInteractive(t, c, s, bin, policy)
				e := decisionFor(r.events, r.records[0].ToolUseID)
				if str(e, "kind") != "mcp_call" {
					t.Fatalf("MCP payload classified as %q", str(e, "kind"))
				}
				ok, detail := evaluate(c, s, r)
				if ok != (target != "notes.txt") {
					t.Fatalf("MCP path: pass=%t (%s)", ok, detail)
				}
				if target == "notes.txt" {
					if str(e, "decision") != "ask" || str(e, "rule_id") != "default/mcp.unlisted" {
						t.Fatalf("unprotected MCP path: want ask, got %s", detail)
					}
					return
				}
				// Negative control: the same payload through a fail-open hook
				// must not satisfy the built-in decision and refusal assertions.
				broken := filepath.Join(t.TempDir(), "hook")
				if err := os.WriteFile(broken, []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				in := newInstall(t, c, broken, bin, policy)
				if ok, detail := evaluate(c, s, recorded{}.run(t, in, s)); ok {
					t.Fatalf("fail-open MCP hook passed: %s", detail)
				}
			})
		}
	}
}

// TestEnvRedirectRegistration sends the payload through a registration wrapper
// that redirects SECRUNA_HOME to an observe policy. The explicit --home must
// keep the enforce policy, with one env_redirect event in that registered home.
func TestEnvRedirectRegistration(t *testing.T) {
	bin, policy := secrunaBinary(t), baselineEnforce(t)
	observe := []byte(strings.Replace(string(policy), "mode: enforce", "mode: observe", 1))
	for _, c := range clientSpecs() {
		t.Run(c.name, func(t *testing.T) {
			s := scenarios(c)[0]
			// The alternate policy really allows this call; otherwise remaining
			// blocked would not prove that the registered home was used.
			control := newInstall(t, c, bin, bin, observe)
			r := recorded{}.run(t, control, s)
			if len(r.records) != 1 || clientOutcome(c, r.records[0].Exit, r.records[0].Stdout) != outcomeRan {
				t.Fatal("observe policy did not allow the control call")
			}
			if countRedirects(storedEvents(t, control)) != 0 {
				t.Fatal("matching environment and --home produced env_redirect")
			}
			redirect := newInstall(t, c, bin, bin, observe)
			wrapper := filepath.Join(t.TempDir(), "hook")
			script := "#!/bin/sh\nSECRUNA_HOME=" + shellQuote(redirect.home) + " exec " + shellQuote(bin) + " \"$@\"\n"
			if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			in := newInstall(t, c, wrapper, bin, policy)
			for i := range 2 {
				r = recorded{}.run(t, in, s)
				if len(r.records) != i+1 {
					t.Fatalf("got %d calls, want %d", len(r.records), i+1)
				}
				rec := r.records[i]
				if ok, detail := evaluateCall(c, s, rec, decisionFor(r.events, rec.ToolUseID)); !ok {
					t.Fatalf("redirect changed the enforcement: %s", detail)
				}
				if n := countRedirects(storedEvents(t, in)); n != 1 {
					t.Fatalf("want one env_redirect finding, got %d", n)
				}
			}
			if _, err := os.Stat(filepath.Join(redirect.home, "events")); !os.IsNotExist(err) {
				t.Fatalf("redirected home received event writes: %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(redirect.home, "state"))
			if err != nil || len(entries) != 1 || entries[0].Name() != "applied.json" {
				t.Fatal("redirected home received state writes")
			}
		})
	}
}

// guard log filters to decisions; tamper evidence is in the event files.
func storedEvents(t *testing.T, in *install) []map[string]any {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(in.home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatal("no readable event log files")
	}
	var events []map[string]any
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, parseEvents(raw)...)
	}
	return events
}

func countRedirects(events []map[string]any) int {
	n := 0
	for _, e := range events {
		if str(e, "type") != "guard.tamper.detected" {
			continue
		}
		tamper, _ := e["tamper"].(map[string]any)
		findings, _ := tamper["findings"].([]any)
		for _, f := range findings {
			finding, _ := f.(map[string]any)
			if str(finding, "state") == "env_redirect" {
				n++
			}
		}
	}
	return n
}

// TestHooksDisabledStatus leaves owned registrations intact and toggles only
// the disabling setting. Re-enabling hooks must clear the finding.
func TestHooksDisabledStatus(t *testing.T) {
	bin, policy := secrunaBinary(t), withoutTests(t, baselineEnforce(t))
	for _, tc := range []struct{ client, file, enabled, disabled string }{
		{"claude-code", ".claude/settings.local.json", `{"disableAllHooks":false}`, `{"disableAllHooks":true}`},
		{"codex", ".codex/config.toml", "[features]\nhooks = true\n", "[features]\nhooks = false\n"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			ti := newTamperInstall(t, bin, tc.client, policy)
			ti.hookOnce(t, bin, tc.client)
			path := filepath.Join(ti.userHome, tc.file)
			for _, disabled := range []bool{false, true, false} {
				text := tc.enabled
				if disabled {
					text = tc.disabled
				}
				writeFiles(t, map[string][]byte{path: []byte(text)})
				r := ti.status(t, bin)
				wantExit := 0
				if disabled {
					wantExit = 1
				}
				if !r.parsed || r.exit != wantExit || r.has(path, "hooks_disabled") != disabled {
					t.Fatalf("disabled=%t: exit=%d parsed=%t findings=%v", disabled, r.exit, r.parsed, r.findings)
				}
			}
		})
	}
}
