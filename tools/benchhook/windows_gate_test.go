// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestWindowsReleaseGate keeps the native checks and the latency comparison required.
// Runtime evidence comes from the named Windows tests; this checks their CI wiring.
func TestWindowsReleaseGate(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Other jobs use scalar needs, so inspect only the relevant job nodes.
	var document map[string]yaml.Node
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	var jobs map[string]yaml.Node
	node := document["jobs"]
	if err := node.Decode(&jobs); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"gate", "latency_windows", "windows", "keychain_windows"} {
		job := jobs[name]
		var value struct {
			Runner string `yaml:"runs-on"`
			Steps  []struct {
				Run string
				Env map[string]string
			}
		}
		if err := job.Decode(&value); err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, s := range value.Steps {
			text += s.Run + "\n"
			for _, v := range s.Env {
				text += v + "\n"
			}
		}
		wants := map[string][]string{
			"gate":             {"needs.latency_windows.result", `test "$LATENCY_WINDOWS" = success`},
			"latency_windows":  {"tools/benchhook latency", "compare --baseline bench/baseline-windows-amd64.json", "--max-regression 20 --max-rss-mib 40", "TestWindowsPeakRSS"},
			"windows":          {"./internal/controlclient/... ./internal/platform/...", "PASS: TestSaveDeviceRestrictsHomeToUser", "PASS: TestSpawnSurvivesGroupTermination"},
			"keychain_windows": {"TestCredentialManagerRoundTrip", "PASS: TestCredentialManagerRoundTrip"},
		}
		for _, want := range wants[name] {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if name == "latency_windows" && value.Runner != "windows-latest" {
			t.Error("latency must run on windows-latest")
		}
	}
	var gate struct{ Needs []string }
	gateNode := jobs["gate"]
	if err := gateNode.Decode(&gate); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(gate.Needs, "latency_windows") {
		t.Error("latency is absent from gate needs")
	}
}
