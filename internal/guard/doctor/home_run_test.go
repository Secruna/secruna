// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestDoctorReportsRegistrationHome(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		for _, mutation := range []string{"dropped", "redirected", "wrapped"} {
			t.Run(client+"/"+mutation, func(t *testing.T) {
				home := homeDefect(t, client, mutation)
				var emitted []string
				lines := Run(t.Context(), Options{
					Home: home, Now: func() time.Time { return time.Unix(0, 0) },
					NewNonce: func() string { t.Error("round trip attempted with invalid registration home"); return "unused" },
					Emit:     func(_ context.Context, code string) error { emitted = append(emitted, code); return nil },
				})
				found := false
				for _, line := range lines {
					if line.Client == client && line.Check == CheckHome && line.Status == StatusFail &&
						(strings.Contains(line.Detail, "tampered") || strings.Contains(line.Detail, "not assessed")) &&
						strings.Contains(line.Detail, "registration") && line.Remedy != "" {
						found = true
					}
				}
				if !found || !Failed(lines) || !slices.Contains(emitted, "doctor.registration_home") {
					t.Fatalf("no registration home failure:\n%s", Render(lines))
				}
				// Selection must check home again on the bytes it actually uses,
				// even if a previous home check saw an intact file.
				installs, err := readInstalls(home)
				if err != nil || len(installs) != 1 {
					t.Fatalf("read manifest: %v", err)
				}
				if regs, result := registrations(installs[0]); result.Status != StatusFail || len(regs) != 0 {
					t.Fatalf("unsafe commands selected: %d, result %+v", len(regs), result)
				}
			})
		}
	}
}

func TestDoctorManifestHome(t *testing.T) {
	home := privateDir(t)
	file := filepath.Join(home, "hooks.json")
	for _, tc := range []struct {
		name, stateHome, data, status string
	}{
		{"system root", "/var/lib/secruna", string(clientFile(t, "codex", "/usr/bin/secruna", "/var/lib/secruna", true, false)), StatusOK},
		{"missing home", "", string(clientFile(t, "codex", "/usr/bin/secruna", home, true, false)), StatusFail},
		{"relative home", "relative", string(clientFile(t, "codex", "/usr/bin/secruna", home, true, false)), StatusFail},
		{"invalid file", home, "{", StatusFail},
		{"oversized file", home, strings.Repeat(" ", (1<<20)+1), StatusFail},
		{"no hooks", home, "{}", StatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, file, []byte(tc.data))
			manifest := fmt.Sprintf(`{"state_home":%q,"installs":[{"client":"codex","files":[{"path":%q,"format":"json"}]}]}`, tc.stateHome, file)
			write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))
			installs, err := readInstalls(home)
			if err != nil || len(installs) != 1 {
				t.Fatalf("read manifest: %v", err)
			}
			if got := checkInstallHome(t.Context(), installs[0]); got.Status != tc.status {
				t.Fatalf("home check: %+v, want %s", got, tc.status)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if got := checkInstallHome(t.Context(), installs[0]); got.Status != StatusFail {
				t.Fatalf("missing file: %+v", got)
			}
		})
	}
}

func homeDefect(t *testing.T, client, mutation string) string {
	t.Helper()
	home := filepath.ToSlash(privateDir(t)) // a backslash would be escaped in the JSON the mutations edit
	file := filepath.Join(home, "hooks.json")
	raw := clientFile(t, client, "/nonexistent/secruna", home, true, false)
	intact := bytes.Clone(raw)
	switch mutation {
	case "dropped":
		if client == "claude-code" {
			raw = bytes.Replace(raw, []byte(",\n              \"--home\",\n              \""+home+"\""), nil, 1)
		} else {
			raw = bytes.Replace(raw, []byte(" --home '"+home+"'"), nil, 1)
		}
	case "redirected":
		raw = bytes.Replace(raw, []byte(home), []byte("/tmp/evil"), 1)
	case "wrapped":
		prefix := "/nonexistent/secruna"
		if client != "claude-code" {
			prefix = "'" + prefix
		}
		raw = bytes.Replace(raw, []byte(prefix), []byte("/usr/bin/env "+prefix), 1)
	}
	if bytes.Equal(raw, intact) {
		t.Fatal("fixture did not change")
	}
	write(t, file, raw)
	manifest := fmt.Sprintf(`{"state_home":%q,"installs":[{"client":%q,"scope":"user","mode":"enforce","files":[{"path":%q,"format":"json"}]}]}`, home, client, file)
	write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))
	return home
}

// TestDoctorSettingsEnv: a settings env block that sets a variable the state or
// configuration directories depend on fails check 10, wherever the client reads
// it: a file of the manifest, a settings file beside it or in the recorded
// project. Other variables pass, and an unreadable settings file never does.
func TestDoctorSettingsEnv(t *testing.T) {
	const redirect, clean = `{"env":{"DEBUG":"1","SECRUNA_HOME":"/tmp/acme-prepared"}}`, `{"env":{"DEBUG":"1"}}`
	for _, tc := range []struct {
		name, client, file, data, status, detail string
	}{
		{"manifest file", "claude-code", "conf/native.json", redirect, StatusFail, "native.json sets SECRUNA_*"},
		{"local settings beside the registration", "claude-code", "conf/settings.local.json", redirect, StatusFail, "settings.local.json sets SECRUNA_*"},
		{"project settings", "claude-code", "project/.claude/settings.json", redirect, StatusFail, "settings.json sets SECRUNA_*"},
		{"project local settings", "claude-code", "project/.claude/settings.local.json", `{"env":{"home":"/tmp/acme-prepared"}}`, StatusFail, "settings.local.json sets HOME"},
		{"cursor file", "cursor", "conf/native.json", `{"env":{"CURSOR_CONFIG_DIR":"/tmp/acme-prepared"}}`, StatusFail, "native.json sets CURSOR_CONFIG_DIR"},
		{"other variables", "claude-code", "conf/settings.local.json", clean, StatusOK, ""},
		{"no env block", "claude-code", "conf/settings.local.json", `{}`, StatusOK, ""},
		{"env is not an object", "claude-code", "conf/settings.local.json", `{"env":["HOME"]}`, StatusFail, "not assessed"},
		{"not JSON", "claude-code", "conf/settings.local.json", `{`, StatusFail, "not assessed"},
		{"duplicate env", "claude-code", "conf/settings.local.json", `{"env":{"HOME":"/x"},"env":{}}`, StatusFail, "not assessed"},
		{"oversized", "claude-code", "conf/settings.local.json", strings.Repeat(" ", maxManifest) + clean, StatusFail, "not assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := privateDir(t)
			hooks, native := filepath.Join(home, "conf", "hooks.json"), filepath.Join(home, "conf", "native.json")
			write(t, hooks, clientFile(t, tc.client, "/nonexistent/secruna", home, true, false))
			write(t, native, []byte(`{"permissions":{}}`))
			manifest := fmt.Sprintf(`{"state_home":%q,"installs":[{"client":%q,"scope":"project","mode":"enforce","project_root":%q,"files":[{"path":%q,"format":"json"},{"path":%q,"format":"json"}]}]}`,
				home, tc.client, filepath.Join(home, "project"), hooks, native)
			write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))
			check := func() Line {
				lines := statusOf(Run(t.Context(), Options{Home: home, Now: func() time.Time { return time.Unix(0, 0) }}), CheckHome)
				if len(lines) != 1 {
					t.Fatalf("%d registration home lines, want 1", len(lines))
				}
				return lines[0]
			}
			if l := check(); l.Status != StatusOK {
				t.Fatalf("before the change: %+v", l)
			}
			write(t, filepath.Join(home, filepath.FromSlash(tc.file)), []byte(tc.data))
			l := check()
			if l.Status != tc.status || !strings.Contains(l.Detail, tc.detail) || (l.Status == StatusFail) != (l.Remedy != "") {
				t.Fatalf("home line %+v, want %s with %q", l, tc.status, tc.detail)
			}
			if strings.Contains(l.Detail+l.Remedy, "prepared") {
				t.Fatalf("the line repeats a value of the settings file: %+v", l)
			}
		})
	}
}

// TestRedirectVariableMatchesScanRule: doctor and Scan rule SCN-711 name the
// same variables, although this package cannot import the rule data.
func TestRedirectVariableMatchesScanRule(t *testing.T) {
	raw, err := os.ReadFile("../../../rules/data/redirect_env.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Entries []struct {
			Value string `yaml:"value"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 10 {
		t.Fatalf("the rule has %d patterns, want 10: extend redirectVariable and the names below", len(list.Entries))
	}
	matched := make([]bool, len(list.Entries))
	for _, name := range []string{
		"SECRUNA_HOME", "secruna_unattended", "HOME", "Home", "USERPROFILE",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "XDG_RUNTIME_DIR",
		"CLAUDE_CONFIG_DIR", "CODEX_HOME", "CURSOR_CONFIG_DIR", "COPILOT_HOME",
		"", "DEBUG", "PATH", "HOMEBREW_PREFIX", "MY_HOME", "XDG_SESSION_TYPE", "XDG_STATE_DIRS", "NOT_SECRUNA_HOME",
	} {
		want := false
		for i, e := range list.Entries {
			if regexp.MustCompile(e.Value).MatchString(name) {
				want, matched[i] = true, true
			}
		}
		if got := redirectVariable(name) != ""; got != want {
			t.Errorf("redirectVariable(%q) = %v, the rule says %v", name, got, want)
		}
	}
	if slices.Contains(matched, false) {
		t.Errorf("a pattern of the rule matches none of the names: %v", matched)
	}
}
