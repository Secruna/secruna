// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

// TestJobsOutsideMake keeps the header of ci.yml true: a job either runs a
// Makefile target or is listed there as one that can drift from the local gate.
func TestJobsOutsideMake(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	declared, actual := jobsOutsideMake(t, workflow)
	if diff := cmp.Diff(actual, declared); diff != "" {
		t.Errorf("jobs without a Makefile target, workflow (-) and header (+):\n%s", diff)
	}
	if !slices.Contains(declared, "egress") {
		t.Error("the header does not list the job egress")
	}

	// Negative controls: each edit must make the header and the jobs differ.
	for _, tc := range []struct{ name, old, replacement string }{
		{"unlisted job", "\njobs:\n", "\njobs:\n  extra:\n    steps:\n      - run: tools/go test ./...\n"},
		{"job that only installs tools", "\njobs:\n", "\njobs:\n  extra:\n    steps:\n      - run: make tools TOOLS=zizmor\n"},
		{"job that lost its target", "run: make claims\n", "run: tools/go run ./tools/repo-checks claims\n"},
		{"header without egress", " egress,", ""},
	} {
		broken := strings.Replace(workflow, tc.old, tc.replacement, 1)
		if broken == workflow {
			t.Errorf("%s: the control did not alter ci.yml", tc.name)
			continue
		}
		if declared, actual := jobsOutsideMake(t, broken); cmp.Equal(actual, declared) {
			t.Errorf("%s was not detected", tc.name)
		}
	}
}

var (
	outsideMake = regexp.MustCompile(`Jobs that run no Makefile target: ([a-z0-9, -]+)\.`)
	makeCommand = regexp.MustCompile(`(?m)^\s*make ([a-z][a-z-]*)`)
)

// jobsOutsideMake returns, sorted, the jobs that the header comment lists and
// the jobs that run no make target. "make tools" only installs what a job needs.
func jobsOutsideMake(t *testing.T, workflow string) (declared, actual []string) {
	t.Helper()
	header, _, _ := strings.Cut(workflow, "\nname: ")
	if m := outsideMake.FindStringSubmatch(strings.ReplaceAll(header, "\n# ", " ")); m != nil {
		declared = strings.Split(m[1], ", ")
	}
	var doc ciWorkflow
	if err := yaml.Unmarshal([]byte(workflow), &doc); err != nil {
		t.Fatal(err)
	}
	for id, job := range doc.Jobs {
		runsTarget := false
		for _, step := range job.Steps {
			for _, m := range makeCommand.FindAllStringSubmatch(step.Run, -1) {
				runsTarget = runsTarget || m[1] != "tools"
			}
		}
		if !runsTarget {
			actual = append(actual, id)
		}
	}
	slices.Sort(declared)
	slices.Sort(actual)
	return declared, actual
}
