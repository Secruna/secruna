// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// validateGuardStatus validates doc against the embedded secruna.guard-status/v1.
func validateGuardStatus(doc []byte) error { return schema.Validate(schema.GuardStatusV1, doc) }

// runGuardStatus runs guard status with args under a fresh HOME and returns the exit code and
// standard output.
func runGuardStatus(t *testing.T, args ...string) (int, string) {
	t.Helper()
	statusHome(t)
	return executeGuardStatus(t, args...)
}

// TestGuardStatusIgnoresProcessArgs runs status without arguments while os.Args carries an extra
// positional, as the network namespace child does: the helper must not let cobra fall back to os.Args.
func TestGuardStatusIgnoresProcessArgs(t *testing.T) {
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })
	os.Args = []string{saved[0], "-test.run=^TestGuardStatusIgnoresProcessArgs$", "guard-status-netns-child"}
	code, out := runGuardStatus(t)
	if code != ExitFindings || !strings.Contains(out, "not checked") {
		t.Fatalf("exit %d, want %d with the uninstalled status:\n%s", code, ExitFindings, out)
	}
}

func executeGuardStatus(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := guardStatusCommand(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code, logNow)
	cmd.SetArgs(append([]string{}, args...)) // never nil: cobra would read os.Args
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
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write through an os.Root so the file cannot leave the fixture directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(filepath.Base(path), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// statusInstalledHome is statusInstalledHomeWith with the verification status guard apply records.
func statusInstalledHome(t *testing.T) (string, string) {
	t.Helper()
	return statusInstalledHomeWith(t, "not_verifiable")
}

// statusInstalledHomeWith writes registrations and their ownership hashes, plus one chained
// decision per client; verification is the recorded status of every install. The command uses its
// real policy, managed-settings and tamper readers.
func statusInstalledHomeWith(t *testing.T, verification string) (string, string) {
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
			"client": in.client, "client_version": in.version, "applied_at": "1999-12-01T00:00:00.000Z", "scope": "user", "mode": "enforce", "fail_closed": in.client != "codex",
			"verification": map[string]any{"status": verification},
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
	log, err := eventlog.Open(eventlog.Config{
		Home: state, ChainID: eventlog.HomeChainID(state), OS: runtime.GOOS, Version: "0.0.0-test", Now: logNow,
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
	for _, scenario := range []string{"healthy", "removed registration", "managed hooks disabled", "failed verification"} {
		t.Run(scenario, func(t *testing.T) {
			verification := "not_verifiable" // what guard apply records
			if scenario == "failed verification" {
				verification = "round_trip_failed"
			}
			home, registration := statusInstalledHomeWith(t, verification)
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
			case "failed verification":
				wantCode = ExitFindings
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

// TestGuardStatusInRootTree: secruna guard status is reachable from the command tree of the binary,
// with its --json and --limits flags.
func TestGuardStatusInRootTree(t *testing.T) {
	code := ExitOK
	root := newRoot(t.Context(), &bytes.Buffer{}, &bytes.Buffer{}, Build{Version: "0.0.0-test"}, &code)
	cmd, rest, err := root.Find([]string{"guard", "status", "--json"})
	if err != nil || cmd.CommandPath() != "secruna guard status" || len(rest) != 1 {
		t.Fatalf("guard status not in the command tree: %v, %q, %q", err, cmd.CommandPath(), rest)
	}
	for _, flag := range []string{"json", "limits"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("guard status has no --%s", flag)
		}
	}
}

// TestGuardStatusNetworkNamespaceTag keeps the runtime offline check buildable on Linux under its
// registered developer tag netns, and out of the default suite, whose container refuses namespaces.
func TestGuardStatusNetworkNamespaceTag(t *testing.T) {
	for _, tc := range []struct {
		tags []string
		want bool
	}{{nil, false}, {[]string{"netns"}, true}} {
		for _, file := range []string{"guard_status_netns_linux_test.go", "guard_explain_netns_linux_test.go"} {
			ctx := build.Default
			ctx.GOOS, ctx.BuildTags = "linux", tc.tags
			matched, err := ctx.MatchFile(".", file)
			if err != nil {
				t.Fatal(err)
			}
			if matched != tc.want {
				t.Fatalf("tags %v: network namespace test %s built = %v, want %v", tc.tags, file, matched, tc.want)
			}
		}
	}
}

// TestGuardStatusTrustFromTheTree: guard status, run through the command tree in a repository
// whose policy is trusted, shows the repository layer as active and the trust entry, and prunes
// the entry of a repository that no longer exists.
func TestGuardStatusTrustFromTheTree(t *testing.T) {
	home, _ := statusInstalledHome(t)
	store := state.TrustStore{
		Home: filepath.Join(home, ".secruna"), Now: logNow,
		Log: func(context.Context, string, string, string) error { return nil },
	}
	doc := []byte("version: 1\nname: acme-repo\n")
	repo, gone := filepath.Join(home, "src", "billing"), filepath.Join(home, "src", "retired")
	for _, root := range []string{repo, gone} {
		statusWrite(t, filepath.Join(root, ".secruna", "policy.yaml"), doc)
		if _, err := store.Trust(t.Context(), root, "", doc, state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	code, out, errOut := runTree(t, "guard", "status")
	if code != ExitOK || !regexp.MustCompile(`(?m)^layers\b.*\brepository ✓`).MatchString(out) {
		t.Fatalf("exit %d, stderr %q; want exit 0 and an active repository layer:\n%s", code, errOut, out)
	}
	if !regexp.MustCompile(`(?m)^trust\s+~/src/billing \(sha256:[0-9a-f]{8}…\)$`).MatchString(out) || strings.Contains(out, "retired") ||
		!regexp.MustCompile(`(?m)^\s+1 pruned: the repository no longer exists$`).MatchString(out) {
		t.Fatalf("status does not show the trusted entry and the pruned one:\n%s", out)
	}
	if _, found, err := store.Lookup(t.Context(), gone); err != nil || found {
		t.Fatalf("the entry of a removed repository is kept: found %v, %v", found, err)
	}
	if _, found, err := store.Lookup(t.Context(), repo); err != nil || !found {
		t.Fatalf("the entry of an existing repository is pruned: found %v, %v", found, err)
	}
}

// TestGuardStatusHelpNamesTrustAndTamper: the help says that status shows the trusted repository
// policies, that it removes the entries of repositories that no longer exist (its one change to the
// trust store), and what the tampered line means.
func TestGuardStatusHelpNamesTrustAndTamper(t *testing.T) {
	code, out, errOut := runTree(t, "guard", "status", "--help")
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	text := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{
		"trusted repository policies",
		"Removes the trust entries of repositories that no longer exist",
		"The tampered line names the clients whose Guard registrations were changed or removed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("guard status --help does not say %q:\n%s", want, out)
		}
	}
}

// TestGuardStatusRepositoryLayer: the repository layer is the policy at the repository root, also from a
// subdirectory, and the user policy of a home directory is no repository policy.
func TestGuardStatusRepositoryLayer(t *testing.T) {
	doc := []byte("version: 1\nname: acme-repo\n")
	for _, tc := range []struct {
		name, dir string
		trusted   bool
		want      string
	}{
		{"subdirectory, trusted", "src/billing/api/v1", true, "active"},
		{"subdirectory, not trusted", "src/billing/api/v1", false, "present_not_trusted"},
		{"repository without a policy", "src/other/api", false, "absent"},
		{"home directory", ".", false, "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, _ := statusInstalledHome(t)
			repo := filepath.Join(home, "src", "billing")
			statusWrite(t, filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"))
			statusWrite(t, filepath.Join(home, "src", "other", ".git", "HEAD"), []byte("ref: refs/heads/main\n"))
			statusWrite(t, filepath.Join(repo, ".secruna", "policy.yaml"), doc)
			if tc.trusted {
				store := state.TrustStore{
					Home: filepath.Join(home, ".secruna"), Now: logNow,
					Log: func(context.Context, string, string, string) error { return nil },
				}
				if _, err := store.Trust(t.Context(), repo, "", doc, state.TrustLint{}); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(home, filepath.FromSlash(tc.dir))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			_, out := executeGuardStatus(t, "--json")
			var s doctor.Status
			if err := json.Unmarshal([]byte(out), &s); err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(s.Policy.Layers, func(l doctor.LayerStatus) bool { return l.Layer == "repo" })
			if i < 0 || s.Policy.Layers[i].State != tc.want {
				t.Fatalf("layers %+v; want repo %s", s.Policy.Layers, tc.want)
			}
		})
	}
}

// TestGuardStatusExpiredExceptionFromTheTree: one expired exception is reported as
// "1 expired exception" by guard status run through the command tree (fake clock of synctest).
func TestGuardStatusExpiredExceptionFromTheTree(t *testing.T) {
	home := statusHome(t)
	t.Chdir(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		system := "version: 1\nname: acme\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user]}\n"
		store := state.ExceptionStore{
			Home: filepath.Join(home, ".secruna"),
			Now:  func() time.Time { return time.Date(1999, 12, 1, 9, 0, 0, 0, time.UTC) },
			Log:  func(context.Context, string, string, string, string) error { return nil },
		}
		req := state.ExceptionRequest{Rule: "system/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.", Expires: "1999-12-10", GrantedBy: "alice"}
		if _, diags, err := store.Add(t.Context(), req, []policy.Input{{Data: []byte(system), File: "system", Layer: policy.LayerSystem}}); err != nil {
			t.Fatalf("add: %v %v", err, diags)
		}
		_, out, _ := runTree(t, "guard", "status")
		if !regexp.MustCompile(`(?m)^exceptions\s+0 active · 1 expired\n\s+1 expired exception, ignored\b`).MatchString(out) {
			t.Fatalf("status does not print 1 expired exception:\n%s", out)
		}
	})
}

// TestGuardStatusDeletedRegistrationFromTheTree: after a client's registration file is deleted,
// guard status run through the command tree exits 1 and reports the client as tampered or removed.
func TestGuardStatusDeletedRegistrationFromTheTree(t *testing.T) {
	_, registration := statusInstalledHome(t)
	t.Chdir(t.TempDir())
	if code, out, _ := runTree(t, "guard", "status"); code != ExitOK || strings.Contains(out, "tampered or removed") {
		t.Fatalf("intact install: exit %d:\n%s", code, out)
	}
	if err := os.Remove(registration); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runTree(t, "guard", "status")
	if code != ExitFindings || !regexp.MustCompile(`(?m)^tampered\s+cursor tampered or removed\b`).MatchString(out) {
		t.Fatalf("exit %d; want 1 and cursor tampered or removed:\n%s", code, out)
	}
}

func TestGuardStatusTamperRemedyFromTheTree(t *testing.T) {
	for _, scenario := range []string{"disabled hooks", "unreadable registration", "modified registration", "removed and disabled"} {
		t.Run(scenario, func(t *testing.T) {
			home, registration := statusInstalledHome(t)
			t.Chdir(t.TempDir())
			wantState, wantRemedy := "hooks_disabled", false
			switch scenario {
			case "disabled hooks", "removed and disabled":
				statusWrite(t, filepath.Join(home, ".codex", "config.toml"), []byte("[features]\nhooks = false\n"))
				if scenario == "removed and disabled" {
					if err := os.Remove(registration); err != nil {
						t.Fatal(err)
					}
					wantRemedy = true
				}
			case "unreadable registration":
				statusWrite(t, registration, bytes.Repeat([]byte(" "), (1<<20)+1))
				wantState = "unreadable"
			case "modified registration":
				statusWrite(t, registration, []byte(`{"hooks":{}}`))
				wantState, wantRemedy = "modified", true
			}
			synctest.Test(t, func(t *testing.T) {
				code, out, errOut := runTree(t, "guard", "status")
				if code != ExitFindings || errOut != "" || !strings.Contains(out, wantState) {
					t.Fatalf("exit %d, stderr %q; want finding %s:\n%s", code, errOut, wantState, out)
				}
				remedy := regexp.MustCompile(`(?m)^tampered\s+cursor tampered or removed; run secruna guard apply to restore$`)
				if remedy.MatchString(out) != wantRemedy || strings.Contains(out, "tampered or removed") != wantRemedy {
					t.Fatalf("want cursor repair message %v:\n%s", wantRemedy, out)
				}
			})
		})
	}
}

func TestGuardStatusUnreadableTrustFromTheTree(t *testing.T) {
	for _, scenario := range []string{"absent", "empty", "malformed", "directory"} {
		t.Run(scenario, func(t *testing.T) {
			home, _ := statusInstalledHome(t)
			t.Chdir(t.TempDir())
			path := filepath.Join(home, ".secruna", "state", "trust.json")
			wantCode := ExitOK
			switch scenario {
			case "empty":
				statusWrite(t, path, []byte(`{"schema":"secruna.trust/v1","entries":[]}`))
			case "malformed":
				statusWrite(t, path, []byte("{"))
				wantCode = ExitFindings
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				wantCode = ExitFindings
			}
			synctest.Test(t, func(t *testing.T) {
				for _, format := range []string{"text", "json"} {
					args := []string{"guard", "status"}
					if format == "json" {
						args = append(args, "--json")
					}
					code, out, errOut := runTree(t, args...)
					if code != wantCode || errOut != "" {
						t.Errorf("%s: exit %d, stderr %q; want exit %d:\n%s", format, code, errOut, wantCode, out)
					}
					if format == "text" && regexp.MustCompile(`(?m)^trust\s+not assessed$`).MatchString(out) != (wantCode == ExitFindings) {
						t.Errorf("trust assessment does not reflect readability:\n%s", out)
					}
				}
			})
		})
	}
}

// TestGuardStatusUnreadableStoresFromTheTree: an exceptions or pause store that cannot be read is
// shown as not assessed and makes guard status exit 1, in the text and the JSON form.
func TestGuardStatusUnreadableStoresFromTheTree(t *testing.T) {
	for _, tc := range []struct{ label, file string }{
		{"exceptions", "exceptions.yaml"}, {"pause", filepath.Join("state", "pause.json")},
	} {
		for _, scenario := range []string{"malformed", "directory"} {
			t.Run(tc.label+" "+scenario, func(t *testing.T) {
				home, _ := statusInstalledHome(t)
				t.Chdir(t.TempDir())
				path := filepath.Join(home, ".secruna", tc.file)
				if scenario == "malformed" {
					statusWrite(t, path, []byte("{"))
				} else if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				code, out, errOut := runTree(t, "guard", "status")
				if code != ExitFindings || errOut != "" || !regexp.MustCompile(`(?m)^`+tc.label+`\s+not assessed$`).MatchString(out) {
					t.Errorf("exit %d, stderr %q; want exit 1 and %s not assessed:\n%s", code, errOut, tc.label, out)
				}
				if code, out, _ := runTree(t, "guard", "status", "--json"); code != ExitFindings {
					t.Errorf("--json: exit %d; want 1:\n%s", code, out)
				}
			})
		}
	}
}
