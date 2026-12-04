// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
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
