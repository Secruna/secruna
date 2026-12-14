// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/doctor"
)

// TestGuardDoctorWithoutInstallExitsOne: without an install doctor fails closed with exit 1,
// prints a remedy for each failing line and logs one guard.error per failing check.
func TestGuardDoctorWithoutInstallExitsOne(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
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
