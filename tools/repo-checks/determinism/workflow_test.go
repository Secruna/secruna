// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestDeterminismWorkflow exercises the actual workflow prerequisite script:
// an explicit false plan passes without hosted legs; a true plan requires both
// legs to succeed; failed, skipped or unknown planning never passes.
func TestDeterminismWorkflow(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]yaml.Node
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	var job struct {
		If    string
		Needs []string
		Steps []struct {
			ID, If, Run string
			Env         map[string]string
		}
	}
	node := workflow.Jobs["determinism"]
	if err := node.Decode(&job); err != nil {
		t.Fatal(err)
	}
	if job.If != "always()" {
		t.Errorf("determinism condition = %q, want always()", job.If)
	}
	if !reflect.DeepEqual(job.Needs, []string{"plan", "macos", "windows"}) {
		t.Errorf("unexpected determinism dependencies: %v", job.Needs)
	}
	script := ""
	wantEnv := map[string]string{
		"PLAN":    "${{ needs.plan.result }}",
		"RUN":     "${{ needs.plan.outputs.run }}",
		"MACOS":   "${{ needs.macos.result }}",
		"WINDOWS": "${{ needs.windows.result }}",
	}
	for _, step := range job.Steps {
		if step.ID == "prerequisites" {
			script = step.Run
			if step.If != "" || !reflect.DeepEqual(step.Env, wantEnv) {
				t.Errorf("prerequisites must run unconditionally with dependency results: %+v", step)
			}
		} else if step.Run != "" && step.If != "needs.plan.outputs.run == 'true'" {
			t.Errorf("corpus command must run only for an explicit true plan: %+v", step)
		}
	}
	if script == "" {
		t.Fatal("missing prerequisite validation script")
	}
	path := filepath.Join(t.TempDir(), "prerequisites.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, plan := range []string{"success", "failure", "cancelled", "skipped", ""} {
		for _, run := range []string{"true", "false", "", "unknown"} {
			for _, macos := range []string{"success", "failure", "cancelled", "skipped", ""} {
				for _, windows := range []string{"success", "failure", "cancelled", "skipped", ""} {
					cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", path)
					cmd.Env = []string{"PLAN=" + plan, "RUN=" + run, "MACOS=" + macos, "WINDOWS=" + windows}
					output, err := cmd.CombinedOutput()
					want := plan == "success" && (run == "false" || (run == "true" && macos == "success" && windows == "success"))
					if (err == nil) != want {
						t.Errorf("plan=%q run=%q macos=%q windows=%q: err=%v, want success=%v; %s", plan, run, macos, windows, err, want, output)
					}
				}
			}
		}
	}
}

// TestScanListsCompareCommonTests: the Windows tier-1 Scan step and its Linux
// comparison reduce their lists of passed tests with the same common command
// and count and hash only the reduced list, so both sides compare the tests
// built for Linux and Windows and a failing filter ends the step.
func TestScanListsCompareCommonTests(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/platforms.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ ID, Name, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{}
	for _, step := range workflow.Jobs["windows"].Steps {
		if step.ID == "scan_t1" {
			scripts["windows"] = step.Run
		}
	}
	for _, step := range workflow.Jobs["determinism"].Steps {
		if step.Name == "Scan: the passed tests of Windows equal those of Linux" {
			scripts["linux"] = step.Run
		}
	}
	const filter = `go run ./tools/repo-checks/determinism common -goos linux,windows -out "$out/common.txt" "$out/passed.txt" | tee "$out/common.log"` + "\n"
	for _, side := range []string{"windows", "linux"} {
		script := scripts[side]
		if script == "" {
			t.Fatalf("%s: the Scan step is missing", side)
		}
		if strings.Count(script, filter) != 1 || !strings.Contains(script, "pipefail") {
			t.Errorf("%s: want the common filter once in a pipefail script", side)
		}
		i := strings.Index(script, filter)
		for _, want := range []string{`count=$(wc -l < "$out/common.txt" | tr -d ' ')`, `sum=$(sha256sum < "$out/common.txt" | cut -d' ' -f1)`} {
			if j := strings.Index(script, want); j < i {
				t.Errorf("%s: want %s after the filter", side, want)
			}
		}
		if strings.Contains(script, `< "$out/passed.txt"`) || strings.Contains(script, "|| true") {
			t.Errorf("%s: the unfiltered list is counted or hashed, or a failure is ignored", side)
		}
	}
}
