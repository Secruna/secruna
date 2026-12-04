// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
	home := t.TempDir()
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
	home := t.TempDir()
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
