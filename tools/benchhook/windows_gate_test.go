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

// TestWindowsReleaseGate keeps the Windows Scan suites required for a release (tier 1 for Scan).
// Runtime evidence comes from the Windows job itself; this checks its CI wiring.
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
	checkWindowsScanGate(t, jobs)
}

// checkWindowsScanGate: in the Windows job, the step "Scan: rule-fixture and end-to-end suites"
// runs the rule-fixture suites and the Scan end-to-end and corpus tests and exits 1 when any of
// them fails; neither the step nor the job continues on error; the gate job needs the Windows job
// and hands its result to the platform gate; and the release workflow calls platforms.yml in the
// job platforms, which build-sign needs.
func checkWindowsScanGate(t *testing.T, jobs map[string]yaml.Node) {
	t.Helper()
	var windows struct {
		ContinueOnError any `yaml:"continue-on-error"`
		Steps           []struct {
			Name            string
			Run             string
			ContinueOnError any `yaml:"continue-on-error"`
		}
	}
	node := jobs["windows"]
	if err := node.Decode(&windows); err != nil {
		t.Fatal(err)
	}
	if windows.ContinueOnError != nil {
		t.Error("the Windows job continues on error")
	}
	var scan string
	for _, s := range windows.Steps {
		if strings.HasPrefix(s.Name, "Scan: rule-fixture and end-to-end suites") {
			scan = s.Run
			if s.ContinueOnError != nil {
				t.Error("the Windows Scan step continues on error")
			}
		}
	}
	for _, want := range []string{
		`go test -count=1 -timeout=30m -json ./internal/scan/... > "$out/scan.json" 2> "$out/stderr.log" || status=$?`,
		`go test -count=1 -timeout=30m -json -run '^(TestScan|TestCorpus|TestRedactionCorpus|`,
		`if [ "$status" != 0 ]; then echo "The Scan suites failed on Windows (tier 1)."; exit 1; fi`,
	} {
		if !strings.Contains(scan, want) {
			t.Errorf("the Windows Scan step lacks %q", want)
		}
	}
	var gate struct {
		Needs []string
		Steps []struct {
			Run string
			Env map[string]string
		}
	}
	gateNode := jobs["gate"]
	if err := gateNode.Decode(&gate); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(gate.Needs, "windows") {
		t.Error("the Windows job is absent from gate needs")
	}
	handed := false
	for _, s := range gate.Steps {
		handed = handed || s.Env["WINDOWS"] == "${{ needs.windows.result }}" && strings.Contains(s.Run, `-windows "$WINDOWS"`)
	}
	if !handed {
		t.Error("the platform gate does not receive the result of the Windows job")
	}

	raw, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var release struct {
		Jobs map[string]struct {
			Uses  string
			Needs []string
		}
	}
	if err := yaml.Unmarshal(raw, &release); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(release.Jobs["platforms"].Uses, "./.github/workflows/platforms.yml") {
		t.Error("the release job platforms does not call platforms.yml")
	}
	if !slices.Contains(release.Jobs["build-sign"].Needs, "platforms") {
		t.Error("build-sign does not need the job platforms")
	}
}
