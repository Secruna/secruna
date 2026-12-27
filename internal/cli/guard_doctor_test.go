// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// TestGuardDoctorWithoutInstallExitsOne: without an install doctor fails closed with exit 1,
// prints a remedy for each failing line and logs one guard.error per failing check.
func TestGuardDoctorWithoutInstallExitsOne(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SECRUNA_HOME", "")
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := newGuardDoctor(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if code != ExitFindings || !strings.Contains(stdout.String(), "fail") || !strings.Contains(stdout.String(), "remedy:") {
		t.Fatalf("exit %d, stdout:\n%s\nstderr: %s", code, stdout.String(), stderr.String())
	}
	logs, err := filepath.Glob(filepath.Join(home, ".secruna", "events", "*.jsonl"))
	if err != nil || len(logs) != 1 {
		t.Fatalf("event log files: %v %v", logs, err)
	}
	raw, err := os.ReadFile(logs[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"code":"doctor.policy"`, `"code":"doctor.registration"`, `"code":"doctor.log"`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("no guard.error %s in the log", want)
		}
	}
}

// TestGuardDoctorHelpNamesControlCheck: --help says that doctor contacts Control, on which devices, and what it
// checks there.
func TestGuardDoctorHelpNamesControlCheck(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := newGuardDoctor(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	help := strings.Join(strings.Fields(stdout.String()), " ")
	for _, want := range []string{
		"On an enrolled device it also contacts Control", "answers within 3 seconds", "signed membership request",
		"clock is within 30 seconds",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("--help does not say %q:\n%s", want, stdout.String())
		}
	}
}

// TestGuardDoctorReportsDroppedHome: guard doctor, run through the command tree, checks the
// registrations of every file of the manifest against its state home and reports a Claude Code
// registration whose --home argument was removed, with exit 1.
func TestGuardDoctorReportsDroppedHome(t *testing.T) {
	home, _ := statusInstalledHome(t)
	t.Chdir(t.TempDir())
	secrunaHome := filepath.Join(home, ".secruna")
	manifest := filepath.Join(secrunaHome, "state", "applied.json")
	var m map[string]any
	raw, err := os.ReadFile(manifest)
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatalf("manifest: %v", err)
	}
	m["state_home"] = secrunaHome
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	statusWrite(t, manifest, raw)
	homeLine := regexp.MustCompile(`(?m)^(ok|fail)\s+claude-code\s+registration_home\s+(.*)$`)
	_, out, _ := runTree(t, "guard", "doctor")
	if got := homeLine.FindStringSubmatch(out); got == nil || got[1] != "ok" {
		t.Fatalf("intact registrations: home line %q:\n%s", got, out)
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	raw, err = os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	dropped := strings.ReplaceAll(string(raw), " --home '"+secrunaHome+"'", "")
	if dropped == string(raw) {
		t.Fatal("the fixture registration carries no --home")
	}
	statusWrite(t, settings, []byte(dropped))
	code, out, _ := runTree(t, "guard", "doctor")
	got := homeLine.FindStringSubmatch(out)
	if code != ExitFindings || got == nil || got[1] != "fail" || got[2] != "registration tampered: "+doctor.FindingHookWithoutHome {
		t.Fatalf("exit %d, home line %q; want exit 1 and %s:\n%s", code, got, doctor.FindingHookWithoutHome, out)
	}
}

func TestGuardDoctorVersionFloor(t *testing.T) {
	for _, tc := range []struct {
		name, client, version, mode, status string
	}{
		{"below enforce floor", "claude-code", "2.1.294", "enforce", doctor.StatusFail},
		{"at enforce floor", "claude-code", "2.1.295", "enforce", doctor.StatusOK},
		{"observe below enforce floor", "claude-code", "2.1.274", "observe", doctor.StatusOK},
		{"below install floor", "claude-code", "2.1.273", "observe", doctor.StatusFail},
		{"cursor below floor", "cursor", "2.9.9", "enforce", doctor.StatusFail},
		{"cursor at floor", "cursor", "3.0.0", "enforce", doctor.StatusOK},
		{"codex gap", "codex", "0.166.0", "enforce", doctor.StatusWarn},
		{"codex observe", "codex", "0.166.0", "observe", doctor.StatusOK},
		{"codex below minimum", "codex", "0.165.0", "enforce", doctor.StatusFail},
		{"missing version", "claude-code", "", "enforce", doctor.StatusFail},
		{"unknown version", "cursor", "unknown", "enforce", doctor.StatusFail},
		{"unparsed version", "codex", "0.invalid.0", "enforce", doctor.StatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := doctorOptions(t.TempDir(), nil, "0.0.0-test").Version(t.Context(), doctor.Install{
				Client: tc.client, ClientVersion: tc.version, Mode: tc.mode,
			})
			if result.Status != tc.status || (tc.status != doctor.StatusOK && result.Remedy == "") {
				t.Errorf("version check = %+v, want %s with remedy unless ok", result, tc.status)
			}
			if doctor.Failed([]doctor.Line{{Result: result}}) != (tc.status == doctor.StatusFail) {
				t.Errorf("version check failure does not match expected exit status: %+v", result)
			}
		})
	}
}

// TestGuardDoctorCursorSurface: check 3 judges a Cursor CLI install by the CLI's own floor (none
// is fixed) and not by the IDE's, and refuses a surface it does not know.
func TestGuardDoctorCursorSurface(t *testing.T) {
	for _, tc := range []struct{ surface, version, status string }{
		{"", "2.9.9", doctor.StatusFail},
		{"any", "2.9.9", doctor.StatusFail},
		{"ide", "3.0.0", doctor.StatusOK},
		{"cli", "2026.11.20", doctor.StatusOK},
		{"cli", "2.9.9", doctor.StatusOK},
		{"cli", "", doctor.StatusFail},
		{"cli", "unknown", doctor.StatusFail},
		{"web", "3.0.0", doctor.StatusFail},
	} {
		t.Run(tc.surface+"/"+tc.version, func(t *testing.T) {
			got := doctorOptions(t.TempDir(), nil, "0.0.0-test").Version(t.Context(), doctor.Install{
				Client: "cursor", Surface: tc.surface, ClientVersion: tc.version, Mode: "enforce",
			})
			if got.Status != tc.status || (tc.status != doctor.StatusOK && got.Remedy == "") {
				t.Errorf("version check = %+v, want %s", got, tc.status)
			}
		})
	}
}

// TestGuardDoctorManagedCheck: check 4 fails when a client setting switches the hooks off, warns
// while Codex has not been told to trust them, and does not pass a client it has no check for.
func TestGuardDoctorManagedCheck(t *testing.T) {
	for _, tc := range []struct{ name, client, file, data, status, detail string }{
		{"claude-code intact", "claude-code", "", "", doctor.StatusOK, ""},
		{"claude-code hooks disabled", "claude-code", ".claude/settings.json", `{"disableAllHooks": true}`, doctor.StatusFail, "V4: hooks_disabled"},
		{"claude-code unreadable settings", "claude-code", ".claude/settings.json", `{"disableAllHooks": `, doctor.StatusFail, "V4: hooks_disabled"},
		{"cursor", "cursor", "", "", doctor.StatusOK, ""},
		{"codex trust pending", "codex", "", "", doctor.StatusWarn, "V10: trust_pending"},
		{"codex hooks off", "codex", ".codex/config.toml", "[features]\nhooks = false\n", doctor.StatusFail, "V9: hooks_disabled"},
		{"unknown client", "copilot", "", "", doctor.StatusFail, "not assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := statusHome(t)
			if tc.file != "" {
				statusWrite(t, filepath.Join(home, filepath.FromSlash(tc.file)), []byte(tc.data))
			}
			got := doctorOptions(filepath.Join(home, ".secruna"), nil, "0.0.0-test").Managed(t.Context(), doctor.Install{
				Client: tc.client, Scope: "user", Mode: "enforce",
			})
			if got.Status != tc.status || !strings.Contains(got.Detail, tc.detail) || (tc.status != doctor.StatusOK && got.Remedy == "") {
				t.Errorf("managed check = %+v, want %s with %q", got, tc.status, tc.detail)
			}
		})
	}
}

func TestGuardDoctorPolicyCheck(t *testing.T) {
	baseline, err := os.ReadFile("../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	repoPolicy := []byte("version: 1\nname: acme-repo\nrules:\n  - {id: no-terraform, when: {kind: shell, program: [terraform]}, then: blocked, reason: No terraform here.}\n")
	fixedNow := func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) }
	noopLog := func(context.Context, string, string, string) error { return nil }

	// The hook's built-in layer carries the device's protected set as its scope guard, which the
	// cache embeds in every policy it stores (selfprotect.Embedded); check 5 must still match it.
	builtin := *mustBuiltin()
	builtin.Scopes = maps.Clone(builtin.Scopes)
	if builtin.Scopes == nil {
		builtin.Scopes = map[string][]string{}
	}
	builtin.Scopes[action.ScopeGuard] = []string{"/protected/**"}
	populateCache := func(t *testing.T, home, systemPath, repoRoot string, trustRepo bool) *policy.Compiled {
		t.Helper()
		c := runtimecache.Cache{
			Home:       home,
			SystemPath: systemPath,
			Version:    "0.0.0-test",
			Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
			Downgrades: policy.BuiltinDowngrades,
			Builtin:    &builtin,
			Now:        fixedNow,
			Emit:       func(context.Context, runtimecache.ErrorEvent) error { return nil },
		}
		if trustRepo {
			c.Trusted = func(ctx context.Context, r runtimecache.Repository, sum string) (bool, error) {
				return (state.TrustStore{Home: home, Now: fixedNow, Log: noopLog}).Trusted(ctx, r.Root, sum)
			}
		}
		res, err := c.Lookup(t.Context(), runtimecache.Repository{Root: repoRoot, Remote: action.RepoIdentity(repoRoot).Remote})
		if err != nil {
			t.Fatalf("cache lookup: %v", err)
		}
		return res.Policy
	}

	writeFile := func(t *testing.T, path string, data []byte) {
		t.Helper()
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		f, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("matching cache entry passes", func(t *testing.T) {
		home, cwd := t.TempDir(), t.TempDir()
		writeFile(t, filepath.Join(home, "policy.yaml"), baseline)
		populateCache(t, home, "", cwd, false)
		res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", cwd)
		if res.Status != doctor.StatusOK {
			t.Fatalf("checkDoctorPolicy = %+v, want ok", res)
		}
	})

	t.Run("stale cache entry for previous policy fails", func(t *testing.T) {
		home, cwd := t.TempDir(), t.TempDir()
		writeFile(t, filepath.Join(home, "policy.yaml"), baseline)
		populateCache(t, home, "", cwd, false)
		updated := append(bytes.Clone(baseline), []byte("\n# updated\n")...)
		writeFile(t, filepath.Join(home, "policy.yaml"), updated)
		res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", cwd)
		if res.Status != doctor.StatusFail || !strings.Contains(res.Detail, "cache entry") || res.Remedy == "" {
			t.Fatalf("stale cache checkDoctorPolicy = %+v, want fail for missing effective cache entry", res)
		}
	})

	t.Run("corrupt cache file fails", func(t *testing.T) {
		home, cwd := t.TempDir(), t.TempDir()
		writeFile(t, filepath.Join(home, "policy.yaml"), baseline)
		compiled := populateCache(t, home, "", cwd, false)
		hexHash := strings.TrimPrefix(compiled.PolicyHash, "sha256:")
		writeFile(t, filepath.Join(home, "state", "compiled", hexHash+".json"), []byte("{"))
		res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", cwd)
		if res.Status != doctor.StatusFail {
			t.Fatalf("corrupt cache checkDoctorPolicy = %+v, want fail", res)
		}
	})

	t.Run("trusted repo layer requires effective policy cache entry", func(t *testing.T) {
		home, repo := t.TempDir(), t.TempDir()
		writeFile(t, filepath.Join(home, "policy.yaml"), baseline)
		writeFile(t, filepath.Join(repo, ".secruna", "policy.yaml"), repoPolicy)
		// Populate user-only cache entry first.
		populateCache(t, home, "", repo, false)
		// While repo is untrusted, user-only cache entry satisfies check 5.
		if res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", repo); res.Status != doctor.StatusOK {
			t.Fatalf("untrusted repo checkDoctorPolicy = %+v, want ok", res)
		}
		// Trust the repo policy: user-only cache entry is now stale for the combined effective policy.
		if _, err := (state.TrustStore{Home: home, Now: fixedNow, Log: noopLog}).Trust(t.Context(), repo, "", repoPolicy, state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
		if res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", repo); res.Status != doctor.StatusFail || !strings.Contains(res.Detail, "cache entry") {
			t.Fatalf("trusted repo with user-only cache = %+v, want fail for missing effective cache entry", res)
		}
		// Re-populating cache with the trusted repo layer makes check 5 pass.
		populateCache(t, home, "", repo, true)
		if res := checkDoctorPolicy(t.Context(), home, "0.0.0-test", "", repo); res.Status != doctor.StatusOK {
			t.Fatalf("trusted repo with matching cache = %+v, want ok", res)
		}
	})
}
