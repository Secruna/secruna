// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestWindowsTier1Candidates keeps the Windows checks of enrolment, key storage and detached sync in
// platforms.yml, and runs the script of each candidate step with a stand-in for the go command: a failure is
// reported and blocks nothing, except the latency comparison once its baseline is recorded.
func TestWindowsTier1Candidates(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct{ Jobs map[string]gateJob }
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	const (
		control  = "Control: device, platform and detached-sync checks"
		keyStore = "Credential Manager: target and stored key"
		measured = "Latency: measure the hook"
		compared = "Latency: compare with the stored baseline"
	)
	passes := "--- PASS: TestSaveDeviceRestrictsHomeToUser (0.00s)\n--- PASS: TestSpawnSurvivesGroupTermination (0.00s)\n--- PASS: TestCredentialManagerRoundTrip (0.00s)"
	for _, tc := range []struct {
		name, job, step string
		output          string // what the stand-in prints
		exit            string // its exit status
		measure         string // the recorded status of the measurement
		baseline        bool
		fails           bool
		want            string // in the job summary or the step output
	}{
		{name: "control passes", job: "windows", step: control, output: passes, exit: "0", want: "Every check passed."},
		{name: "control fails", job: "windows", step: control, output: "--- FAIL: TestSaveDevice (0.00s)\n" + passes, exit: "1", want: "--- FAIL: TestSaveDevice"},
		{name: "control without evidence", job: "windows", step: control, exit: "0", want: "TestSaveDeviceRestrictsHomeToUser pass evidence is missing"},
		{name: "credential passes", job: "keychain_windows", step: keyStore, output: passes, exit: "0", want: "(tier 2): passed."},
		{name: "credential fails", job: "keychain_windows", step: keyStore, output: passes, exit: "1", want: "(tier 2): failed"},
		{name: "credential without evidence", job: "keychain_windows", step: keyStore, exit: "0", want: "(tier 2): failed"},
		{name: "measurement fails", job: "latency_windows", step: measured, exit: "1", want: "status=1"},
		{name: "measurement without evidence", job: "latency_windows", step: measured, exit: "0", want: "status=1"},
		{name: "no baseline", job: "latency_windows", step: compared, exit: "1", measure: "0", want: "not assessed"},
		{name: "no baseline, no measurement", job: "latency_windows", step: compared, exit: "1", measure: "1", want: "measured: no"},
		{name: "baseline met", job: "latency_windows", step: compared, exit: "0", measure: "0", baseline: true, want: "measured: yes"},
		{name: "regression", job: "latency_windows", step: compared, exit: "1", measure: "0", baseline: true, fails: true, want: "measured: yes"},
		{name: "baseline, no measurement", job: "latency_windows", step: compared, exit: "0", measure: "1", baseline: true, fails: true, want: "measured: no"},
		{name: "baseline, measurement not run", job: "latency_windows", step: compared, exit: "0", baseline: true, fails: true, want: "measured: no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			step, ok := workflow.Jobs[tc.job].step(tc.step)
			if !ok {
				t.Fatalf("job %s has no single step %q", tc.job, tc.step)
			}
			dir := t.TempDir()
			summary := filepath.Join(dir, "summary")
			write := func(name, content string, mode os.FileMode) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("bin/go", "#!/bin/sh\nprintf '%s\\n' \"$FAKE_OUTPUT\"\nexit \"$FAKE_EXIT\"\n", 0o700)
			if tc.baseline {
				write("bench/baseline-windows-amd64.json", "{}", 0o600)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", step.Run)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "RUNNER_TEMP="+dir, "GITHUB_STEP_SUMMARY="+summary,
				"GITHUB_OUTPUT="+summary, "MEASURE_STATUS="+tc.measure, "FAKE_OUTPUT="+tc.output, "FAKE_EXIT="+tc.exit)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Fatalf("step ended with %v, want a failure: %t\n%s", err, tc.fails, out)
			}
			written, err := os.ReadFile(summary)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(written), tc.want) {
				t.Errorf("summary and outputs lack %q:\n%s", tc.want, written)
			}
		})
	}

	for job, wants := range map[string][]string{
		"windows":          {"./internal/controlclient/... ./internal/platform/...", "-run '^TestSpawnSurvivesGroupTermination$' ./internal/guard/hook"},
		"keychain_windows": {"-tags keychain_os -count=1 -v -run '^TestCredentialManagerRoundTrip$' ./internal/platform/keychain"},
		"latency_windows": {
			"-run '^TestWindowsPeakRSS$' ./tools/benchhook", "latency --binary ./dist/secruna.exe --runs 500 --warmup 20 --enrolled",
			"compare --baseline bench/baseline-windows-amd64.json --current bench/latency-windows.json --max-regression 20 --max-rss-mib 40",
		},
	} {
		text := ""
		for _, s := range workflow.Jobs[job].Steps {
			text += s.Run
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("job %s lacks %q", job, want)
			}
		}
	}
}
