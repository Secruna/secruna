// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// This is a parity check, not Linux runtime evidence: the local entry point
// must retain all seven CI command blocks, including the four negative controls.
func TestEgressLocalRunner(t *testing.T) {
	workflow, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &doc); err != nil {
		t.Fatal(err)
	}
	var blocks []string
	for _, step := range doc.Jobs["egress"].Steps {
		if step.Run != "" {
			blocks = append(blocks, strings.TrimSpace(step.Run))
		}
	}
	if len(blocks) != 7 {
		t.Fatalf("want build and six runtime checks, got %d blocks", len(blocks))
	}
	script, err := os.ReadFile("run-linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "\nset -eu\n") {
		t.Fatal("local runner must stop on a failed command")
	}
	if !containsSteps(string(script), blocks) {
		t.Fatal("local runner does not retain the CI commands in order")
	}
	for i, block := range blocks {
		// Negative control: losing any build or runtime check must be detected.
		broken := strings.Replace(string(script), block, "", 1)
		if containsSteps(broken, blocks) {
			t.Errorf("missing step %d was not detected", i)
		}
	}
	// The child-execution negative control is not a CI step yet; the local
	// runner must keep its build, its failure branch and both checks.
	for _, command := range []string{
		"-o .cache/bin/secruna-execleak ./tools/repo-checks/egress/testdata/execleak",
		"echo 'execleak was not detected'\n  exit 1",
		"grep -F -- '--pr-base-dir' .cache/execleak.log",
		"grep -F 'subsequent program execution attempt' .cache/execleak.log",
	} {
		if !strings.Contains(string(script), command) {
			t.Errorf("local runner lacks the child-execution control: %q", command)
		}
	}
	for _, command := range []string{
		"-verify-log .cache/egress.log",
		"-verify-log .cache/egress-offline.log",
		"grep -F 'secruna scan'",
		"grep -F '192.0.2.53'",
		"grep -F 'secruna guard hook --client'",
		"grep -F 'command not documented: rules show'",
		"grep -F 'namespace must contain only active loopback'",
	} {
		broken := strings.Replace(string(script), command, "true # disabled", 1)
		if containsSteps(broken, blocks) {
			t.Errorf("disabled check %q was not detected", command)
		}
	}
}

func containsSteps(script string, blocks []string) bool {
	for _, block := range blocks {
		_, after, found := strings.Cut(script, block)
		if !found {
			return false
		}
		script = after
	}
	return true
}
