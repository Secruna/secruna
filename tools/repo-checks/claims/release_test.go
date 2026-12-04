// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// jobBlocks splits the jobs: section of a workflow into the lines of each job,
// keyed by job id. It reads the two-space layout that the repository's
// workflows use; anything else yields no jobs, and so a problem.
func jobBlocks(data string) map[string][]string {
	jobs := map[string][]string{}
	jobID := regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)
	inJobs, current := false, ""

	for _, line := range strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n") {
		switch {
		case line == "jobs:":
			inJobs = true
		case inJobs && line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#"):
			inJobs, current = false, ""
		case inJobs && jobID.MatchString(line):
			current = jobID.FindStringSubmatch(line)[1]
			jobs[current] = nil
		case inJobs && current != "":
			jobs[current] = append(jobs[current], line)
		}
	}

	return jobs
}

// releaseGateProblems returns why a release workflow could draft a release
// while the claims check fails (claims-register.md §7): a job "claims" must run `make claims` without tolerating its
// failure, and the publishing job "release" must need it directly.
func releaseGateProblems(data string) []string {
	jobs := jobBlocks(data)

	var problems []string

	claims, ok := jobs["claims"]

	switch {
	case !ok:
		problems = append(problems, "release.yml has no job claims")
	case slices.ContainsFunc(claims, func(l string) bool {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- "))

		return strings.HasPrefix(trimmed, "continue-on-error:") || strings.HasPrefix(trimmed, "if:")
	}):
		problems = append(problems, "job claims: continue-on-error or if is not allowed")
	case !slices.ContainsFunc(claims, func(l string) bool {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- ")) == "run: make claims"
	}):
		problems = append(problems, "job claims: no step runs make claims")
	}

	release, ok := jobs["release"]
	if !ok {
		return append(problems, "release.yml has no job release")
	}

	needs := regexp.MustCompile(`^    needs:\s*(?:\[([^\]]*)\]|([A-Za-z0-9_-]+))\s*$`)

	needed := false

	for _, line := range release {
		if m := needs.FindStringSubmatch(line); m != nil {
			for _, name := range strings.Split(m[1]+m[2], ",") {
				needed = needed || strings.TrimSpace(name) == "claims"
			}
		}
	}

	if !needed {
		problems = append(problems, "job release does not need claims")
	}

	return problems
}

// TestReleaseNeedsTheClaimsJob: the publishing job of release.yml cannot run
// unless the job claims passed. Negative controls remove the job, remove it
// from needs, tolerate or skip its failure, and replace the check.
func TestReleaseNeedsTheClaimsJob(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}

	for _, problem := range releaseGateProblems(string(data)) {
		t.Error(problem)
	}

	const good = "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    needs: [tag, claims]\n"
	if problems := releaseGateProblems(good); len(problems) != 0 {
		t.Errorf("good workflow: %v", problems)
	}

	for name, sabotage := range map[string]string{
		"no job":          "jobs:\n  release:\n    needs: [tag]\n",
		"not needed":      "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    needs: [tag]\n",
		"no release":      "jobs:\n  claims:\n    steps:\n      - run: make claims\n",
		"tolerated":       "jobs:\n  claims:\n    continue-on-error: true\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"step tolerated":  "jobs:\n  claims:\n    steps:\n      - run: make claims\n        continue-on-error: true\n  release:\n    needs: claims\n",
		"no check":        "jobs:\n  claims:\n    steps:\n      - run: echo make claims\n  release:\n    needs: claims\n",
		"conditional":     "jobs:\n  claims:\n    if: false\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"step skipped":    "jobs:\n  claims:\n    steps:\n      - if: false\n        run: make claims\n  release:\n    needs: claims\n",
		"needs elsewhere": "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    env:\n      needs: claims\n",
		"not a workflow":  "jobs: [\n",
	} {
		if problems := releaseGateProblems(sabotage); len(problems) == 0 {
			t.Errorf("%s: no problem found", name)
		}
	}
}
