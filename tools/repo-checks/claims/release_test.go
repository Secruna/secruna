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
// while the claims check fails (claims-register.md §7): a job "claims" must run
// `make claims` without tolerating its failure (no continue-on-error, no
// condition other than the tag-push-only one, which skips it and so the
// publishing job on a channels-only dispatch; no shell override, no MAKEFLAGS), and the publishing job
// "release" must need it directly and carry no job condition that would let it
// run after a failed or skipped need.
func releaseGateProblems(data, publisher string) []string {
	const pushOnly = "github.event_name == 'push'"

	jobs := jobBlocks(data)

	var problems []string

	claims, ok := jobs["claims"]

	switch {
	case !ok:
		problems = append(problems, "release.yml has no job claims")
	case slices.ContainsFunc(claims, func(l string) bool {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- "))

		if l == "    if: "+pushOnly {
			return false
		}

		return strings.HasPrefix(trimmed, "continue-on-error:") || strings.HasPrefix(trimmed, "if:") ||
			strings.HasPrefix(trimmed, "shell:") || strings.Contains(trimmed, "MAKEFLAGS")
	}):
		problems = append(problems, "job claims: continue-on-error, if, shell or MAKEFLAGS is not allowed")
	case !slices.ContainsFunc(claims, func(l string) bool {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- ")) == "run: make claims"
	}):
		problems = append(problems, "job claims: no step runs make claims")
	}

	release, ok := jobs[publisher]
	if !ok {
		return append(problems, "release.yml has no job release")
	}

	needs := regexp.MustCompile(`^    needs:\s*(?:\[([^\]]*)\]|([A-Za-z0-9_-]+))\s*$`)

	needed := false

	// A job-level condition such as always() or !cancelled() runs the job
	// after a failed need; step conditions (deeper indentation) do not.
	if slices.ContainsFunc(release, func(l string) bool { return strings.HasPrefix(l, "    if:") }) {
		problems = append(problems, "job release: a job condition could run it after claims failed")
	}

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
// from needs, tolerate or skip its failure, swallow its exit code, replace the
// check, and give the publishing job a condition that runs it anyway.
func TestReleaseNeedsTheClaimsJob(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}

	for _, problem := range releaseGateProblems(string(data), "build-sign") {
		t.Error(problem)
	}

	for _, good := range []string{
		"jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    needs: [tag, claims]\n",
		"jobs:\n  claims:\n    if: github.event_name == 'push'\n    steps:\n      - run: make claims\n  release:\n    needs: [tag, claims]\n",
	} {
		if problems := releaseGateProblems(good, "release"); len(problems) != 0 {
			t.Errorf("good workflow: %v", problems)
		}
	}

	for name, sabotage := range map[string]string{
		"no job":          "jobs:\n  release:\n    needs: [tag]\n",
		"not needed":      "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    needs: [tag]\n",
		"no release":      "jobs:\n  claims:\n    steps:\n      - run: make claims\n",
		"tolerated":       "jobs:\n  claims:\n    continue-on-error: true\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"step tolerated":  "jobs:\n  claims:\n    steps:\n      - run: make claims\n        continue-on-error: true\n  release:\n    needs: claims\n",
		"no check":        "jobs:\n  claims:\n    steps:\n      - run: echo make claims\n  release:\n    needs: claims\n",
		"push only step":  "jobs:\n  claims:\n    steps:\n      - if: github.event_name == 'push'\n        run: make claims\n  release:\n    needs: claims\n",
		"push only, also": "jobs:\n  claims:\n    if: github.event_name == 'push' || true\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"release push":    "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    if: github.event_name == 'push'\n    needs: claims\n",
		"conditional":     "jobs:\n  claims:\n    if: false\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"step skipped":    "jobs:\n  claims:\n    steps:\n      - if: false\n        run: make claims\n  release:\n    needs: claims\n",
		"needs elsewhere": "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    env:\n      needs: claims\n",
		"not a workflow":  "jobs: [\n",
		// The publishing job must not run when claims failed or was skipped.
		"release always":    "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    if: always()\n    needs: claims\n",
		"release cancelled": "jobs:\n  claims:\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n    if: ${{ !cancelled() }}\n",
		// make must not ignore errors, and the shell must not swallow them.
		"makeflags":      "jobs:\n  claims:\n    env:\n      MAKEFLAGS: -i\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"step makeflags": "jobs:\n  claims:\n    steps:\n      - run: make claims\n        env:\n          MAKEFLAGS: -i\n  release:\n    needs: claims\n",
		"step shell":     "jobs:\n  claims:\n    steps:\n      - shell: bash +e {0}\n        run: make claims\n  release:\n    needs: claims\n",
		"default shell":  "jobs:\n  claims:\n    defaults:\n      run:\n        shell: bash +e {0}\n    steps:\n      - run: make claims\n  release:\n    needs: claims\n",
		"make ignores":   "jobs:\n  claims:\n    steps:\n      - run: make -i claims\n  release:\n    needs: claims\n",
		"swallowed":      "jobs:\n  claims:\n    steps:\n      - run: make claims || true\n  release:\n    needs: claims\n",
	} {
		if problems := releaseGateProblems(sabotage, "release"); len(problems) == 0 {
			t.Errorf("%s: no problem found", name)
		}
	}
}
