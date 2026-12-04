// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
)

// guardStatusSchema is the design copy of secruna.guard-status/v1; the published and embedded
// copies are split into their own task (see internal/guard/doctor/status_test.go).
const guardStatusSchema = "../../docs/schemas/guard-status-v1.schema.json"

// validateGuardStatus validates doc against guardStatusSchema (draft 2020-12), offline.
func validateGuardStatus(doc []byte) error {
	src, err := os.ReadFile(guardStatusSchema)
	if err != nil {
		return err
	}
	sdoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("file:///guard-status-v1.schema.json", sdoc); err != nil {
		return err
	}
	sch, err := c.Compile("file:///guard-status-v1.schema.json")
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return sch.Validate(v)
}

// runGuardStatus runs guard status with args under a fresh HOME and returns the exit code and
// standard output.
func runGuardStatus(t *testing.T, args ...string) (int, string) {
	t.Helper()
	statusHome(t)
	return executeGuardStatus(t, args...)
}

func executeGuardStatus(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := guardStatusCommand(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code, logNow)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	return code, stdout.String()
}

// statusHome keeps user settings inside the fixture, including client directory overrides.
func statusHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for key, value := range map[string]string{
		"HOME": home, "USERPROFILE": home, "SECRUNA_HOME": filepath.Join(home, ".secruna"),
		"CLAUDE_CONFIG_DIR": filepath.Join(home, ".claude"), "CODEX_HOME": filepath.Join(home, ".codex"),
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	} {
		t.Setenv(key, value)
	}
	return home
}

func statusWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// statusInstalledHome writes registrations and their ownership hashes, plus one chained
// decision per client. The command uses its real policy, managed-settings and tamper readers.
func statusInstalledHome(t *testing.T) (string, string) {
	t.Helper()
	home := statusHome(t)
	state := filepath.Join(home, ".secruna")
	statusWrite(t, filepath.Join(state, "policy.yaml"), []byte("version: 1\nname: acme-test\nmode: enforce\n"))
	bin := filepath.Join(home, "bin", "secruna")
	statusWrite(t, bin, []byte("fixture binary"))
	if err := os.Chmod(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	var installs []any
	for _, in := range []struct{ client, version, dir, file, events string }{
		{"claude-code", "2.1.327", ".claude", "settings.json", "PreToolUse PostToolUse PostToolUseFailure SessionStart ConfigChange"},
		{"cursor", "3.21.18", ".cursor", "hooks.json", "preToolUse beforeShellExecution beforeMCPExecution beforeReadFile postToolUse postToolUseFailure sessionStart"},
		{"codex", "0.171.0", ".codex", "hooks.json", "PreToolUse PostToolUse SessionStart"},
	} {
		hooks := map[string]any{}
		for _, name := range strings.Fields(in.events) {
			pre := strings.HasPrefix(name, "before") || strings.EqualFold(name, "PreToolUse")
			timeout := 10
			if pre {
				timeout = 120
			}
			h := map[string]any{"type": "command", "command": "'" + bin + "' guard hook --client " + in.client + " --event " + name + " --home '" + state + "'", "timeout": timeout}
			if in.client == "cursor" {
				h["failClosed"] = pre
				hooks[name] = []any{h}
			} else {
				if in.client == "claude-code" && pre {
					h["onFailure"] = "block"
				}
				hooks[name] = []any{map[string]any{"matcher": "*", "hooks": []any{h}}}
			}
		}
		raw, err := json.Marshal(map[string]any{"version": 1, "hooks": hooks})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(home, in.dir, in.file)
		statusWrite(t, path, raw)
		installs = append(installs, map[string]any{
			"client": in.client, "client_version": in.version, "scope": "user", "mode": "enforce", "fail_closed": in.client != "codex",
			"verification": map[string]any{"status": "ok"},
			"files":        []any{map[string]any{"path": path, "format": "json", "strategy": "owned_file", "written_sha256": digest(raw)}},
		})
	}
	raw, err := json.Marshal(map[string]any{
		"schema": "secruna.applied/v1", "revision": 1,
		"binary": map[string]any{"path": bin, "sha256": digest([]byte("fixture binary")), "install_channel": "release"}, "installs": installs,
	})
	if err != nil {
		t.Fatal(err)
	}
	statusWrite(t, filepath.Join(state, "state", "applied.json"), raw)
	n := 0
	chain := sha256.Sum256([]byte(state))
	log, err := eventlog.Open(eventlog.Config{
		Home: state, ChainID: fmt.Sprintf("%x", chain[:16]), OS: runtime.GOOS, Version: "0.0.0-test", Now: logNow,
		NewID: func() string { n++; return fmt.Sprintf("evt_%026d", 1000+n) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, client := range []string{"claude-code", "cursor", "codex"} {
		appendEntry(t.Context(), t, log, i, logEntry{logNow(), client, "shell", "auto", "default/local", "", true})
	}
	return home, filepath.Join(home, ".cursor", "hooks.json")
}

func TestGuardStatusInstalledLocalState(t *testing.T) {
	for _, scenario := range []string{"healthy", "removed registration", "managed hooks disabled"} {
		t.Run(scenario, func(t *testing.T) {
			home, registration := statusInstalledHome(t)
			wantCode, wantTamper, wantEvents := ExitOK, "ok", 3
			switch scenario {
			case "removed registration":
				statusWrite(t, registration, []byte(`{"hooks":{}}`))
				wantCode, wantTamper, wantEvents = ExitFindings, "findings", 4
			case "managed hooks disabled":
				statusWrite(t, filepath.Join(home, ".codex", "config.toml"), []byte("[features]\nhooks = false\n"))
				// guard-runtime §10.4 step 2: hook-disabling settings are checked independent of the
				// manifest, so the tamper check reports hooks_disabled and records one event.
				wantCode, wantTamper, wantEvents = ExitFindings, "findings", 4
			}
			code, out := executeGuardStatus(t, "--json")
			if err := validateGuardStatus([]byte(out)); err != nil {
				t.Fatalf("schema: %v\n%s", err, out)
			}
			var s doctor.Status
			if err := json.Unmarshal([]byte(out), &s); err != nil {
				t.Fatal(err)
			}
			if code != wantCode || s.Tamper.Status != wantTamper || s.Log.Chain != "intact" || s.Log.EventsToday != wantEvents || s.Policy.Name != "acme-test" || s.Policy.LastError != nil {
				t.Fatalf("exit %d; want exit %d, tamper %s, %d events and intact chain:\n%s", code, wantCode, wantTamper, wantEvents, out)
			}
			if s.GeneratedAt != logNow().Format("2006-01-02T15:04:05.000Z") {
				t.Fatalf("generated_at = %s; want injected time", s.GeneratedAt)
			}
			if len(s.Clients) != 4 {
				t.Fatalf("clients: %+v", s.Clients)
			}
			for _, c := range s.Clients[:3] {
				wantHook := "ok"
				if scenario == "removed registration" && c.Client == "cursor" || scenario == "managed hooks disabled" && c.Client == "codex" {
					wantHook = "modified"
				}
				if !c.Installed || c.Hook != wantHook || c.LastDecisionAt == nil || *c.LastDecisionAt != logNow().Format("2006-01-02T15:04:05.000Z") {
					t.Errorf("unexpected client status: %+v; want hook %s and fixture decision time", c, wantHook)
				}
				gaps := map[string][]string{"cursor": {"ask_not_enforced_on_preToolUse"}, "codex": {"no_native_ask", "hook_failure_does_not_block"}}[c.Client]
				if scenario == "managed hooks disabled" && c.Client == "codex" {
					gaps = append(gaps, "hooks_disabled")
				}
				for _, gap := range gaps {
					if !slices.Contains(c.Gaps, gap) {
						t.Errorf("%s lacks gap %s: %v", c.Client, gap, c.Gaps)
					}
				}
			}
			if wantTamper == "findings" && len(s.Tamper.Findings) == 0 {
				t.Fatal("tamper findings absent")
			}
			if scenario == "managed hooks disabled" && !slices.ContainsFunc(s.Tamper.Findings, func(f doctor.TamperFinding) bool {
				return f.Client == "codex" && f.State == "hooks_disabled"
			}) {
				t.Fatalf("no codex hooks_disabled finding: %+v", s.Tamper.Findings)
			}
		})
	}
}

// TestGuardStatusWithoutInstallFailsClosed: without an install and a policy, guard status --json
// validates against secruna.guard-status/v1, reports the tamper check as not run, and exits 1.
func TestGuardStatusWithoutInstallFailsClosed(t *testing.T) {
	code, out := runGuardStatus(t, "--json")
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d:\n%s", code, ExitFindings, out)
	}
	if err := validateGuardStatus([]byte(out)); err != nil {
		t.Fatalf("does not validate: %v\n%s", err, out)
	}
	for _, want := range []string{`"status": "not_checked"`, `"hook": "not_installed"`, `"gaps": [`, `"scan_only"`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s in:\n%s", want, out)
		}
	}
	code, out = runGuardStatus(t)
	if code != ExitFindings || !strings.Contains(out, "not supported by Guard (Scan only)") || !strings.Contains(out, "not checked") {
		t.Fatalf("text form, exit %d:\n%s", code, out)
	}
}

// TestGuardStatusNetworkNamespaceTag keeps the runtime offline check buildable on Linux under its
// registered developer tag netns, and out of the default suite, whose container refuses namespaces.
func TestGuardStatusNetworkNamespaceTag(t *testing.T) {
	for _, tc := range []struct {
		tags []string
		want bool
	}{{nil, false}, {[]string{"netns"}, true}} {
		ctx := build.Default
		ctx.GOOS, ctx.BuildTags = "linux", tc.tags
		matched, err := ctx.MatchFile(".", "guard_status_netns_linux_test.go")
		if err != nil {
			t.Fatal(err)
		}
		if matched != tc.want {
			t.Fatalf("tags %v: network namespace test built = %v, want %v", tc.tags, matched, tc.want)
		}
	}
}
