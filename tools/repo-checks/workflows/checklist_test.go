// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// checklistJob finds a job that an item of the release checklist names.
var checklistJob = regexp.MustCompile("\\(job `([a-z-]+)`")

// checklistGaps returns the jobs that the checklist names and the release does
// not have, and the jobs of the release that no item names.
func checklistGaps(text string, jobs []string) (unknown, unnamed []string) {
	var named []string
	for _, match := range checklistJob.FindAllStringSubmatch(text, -1) {
		named = append(named, match[1])
	}

	for _, id := range named {
		if !slices.Contains(jobs, id) {
			unknown = append(unknown, id)
		}
	}

	for _, id := range jobs {
		if !slices.Contains(named, id) {
			unnamed = append(unnamed, id)
		}
	}

	return unknown, unnamed
}

// An item that the release checklist calls asserted names a job that exists: a
// renamed or removed job must not leave a tick that nothing backs. A job that
// asserts something new gets an item, or a reason here.
func TestReleaseChecklistNamesTheJobsOfTheRelease(t *testing.T) {
	t.Parallel()

	withoutItem := []string{
		"build",             // input of rebuild, which compares it
		"build-sign",        // the call of the signing workflow
		"ciwrappers",        // prepares packages, publishes none
		"private-self-test", // rehearsal of the private mode with a throwaway key
	}

	text := readRepositoryFile(t, ".github/ISSUE_TEMPLATE/release.md")

	jobID := regexp.MustCompile(`(?m)^  ([a-z][a-z-]*):$`)

	var jobs []string

	for _, file := range []string{".github/workflows/release.yml", signingTree + "/" + signingFile} {
		_, body, found := strings.Cut(readRepositoryFile(t, file), "\njobs:\n")
		if !found {
			t.Fatalf("%s: no jobs", file)
		}

		for _, match := range jobID.FindAllStringSubmatch(body, -1) {
			jobs = append(jobs, match[1])
		}
	}

	unknown, unnamed := checklistGaps(text, jobs)
	slices.Sort(unnamed)

	if len(unknown) != 0 {
		t.Errorf("the checklist names jobs that the release does not have: %q", unknown)
	}

	if !slices.Equal(unnamed, withoutItem) {
		t.Errorf("jobs without an item = %q, want %q", unnamed, withoutItem)
	}

	// Negative control: an item of a job that is gone, and a job without an item.
	unknown, unnamed = checklistGaps("- [ ] a (job `gone`).\n- [ ] b (job `tag`).\n", []string{"tag", "new"})
	if !slices.Equal(unknown, []string{"gone"}) || !slices.Equal(unnamed, []string{"new"}) {
		t.Fatalf("gaps = %q and %q, want [gone] and [new]", unknown, unnamed)
	}
}

// The install matrix runs `secruna version` and `secruna scan` on every channel, not
// Guard. The checklist therefore asks a person for `secruna guard doctor` once
// per channel; npm and the cask exist only after the draft is published.
func TestReleaseChecklistRunsDoctorOnEveryChannel(t *testing.T) {
	t.Parallel()

	text := readRepositoryFile(t, ".github/ISSUE_TEMPLATE/release.md")

	_, draft, found := strings.Cut(text, "\n## By hand, on the draft\n")
	if !found {
		t.Fatal("the checklist has no section for the draft")
	}

	draft, published, found := strings.Cut(draft, "\n## Public mode, after the draft is published\n")
	if !found {
		t.Fatal("the checklist has no section for the published release")
	}

	for channel, section := range map[string]string{"release archive": draft, "npm": published, "Homebrew": published} {
		item := regexp.MustCompile("(?m)^- \\[ \\] .*`secruna guard doctor`.*" + channel)
		if !item.MatchString(section) {
			t.Errorf("no item runs secruna guard doctor on an installation from the channel %s", channel)
		}
	}
}
