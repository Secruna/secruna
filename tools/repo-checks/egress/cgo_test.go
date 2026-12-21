// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// A cgo-built binary resolves through the C library, whose resolver-cache
// socket (AF_UNIX) the trace reports as a connection attempt. Every binary the
// egress jobs and the local runner trace must therefore be built without cgo.
func TestEgressBuildsWithoutCgo(t *testing.T) {
	workflow, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &doc); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"egress", "egress-enrolled"} {
		steps := doc.Jobs[job].Steps
		if len(steps) == 0 {
			t.Fatalf("ci.yml has no job %s", job)
		}
		var runs []string
		for _, step := range steps {
			runs = append(runs, step.Run)
		}
		checkCgoBuilds(t, "ci.yml job "+job, strings.Join(runs, "\n"))
	}
	script, err := os.ReadFile("run-linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	checkCgoBuilds(t, "run-linux.sh", string(script))

	// Negative control: one build line without the setting must be caught.
	const static = "CGO_ENABLED=0 tools/go build -o .cache/bin/secruna "
	broken := strings.Replace(string(script), static, "tools/go build -o .cache/bin/secruna ", 1)
	if broken == string(script) {
		t.Fatal("negative control did not alter the CLI build line")
	}
	if bad := cgoBuildLines(broken); len(bad) != 1 {
		t.Errorf("negative control: want 1 cgo build line, got %q", bad)
	}
}

func checkCgoBuilds(t *testing.T, where, text string) {
	t.Helper()
	if !strings.Contains(text, "go build") {
		t.Errorf("%s: no go build command found", where)
	}
	for _, line := range cgoBuildLines(text) {
		t.Errorf("%s: build without CGO_ENABLED=0: %s", where, line)
	}
}

// cgoBuildLines returns the go build commands not prefixed by CGO_ENABLED=0.
func cgoBuildLines(text string) []string {
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "go build") && !strings.HasPrefix(line, "CGO_ENABLED=0 tools/go build ") {
			bad = append(bad, line)
		}
	}
	return bad
}
