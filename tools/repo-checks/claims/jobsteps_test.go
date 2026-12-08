// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// stepIndex returns the index of the first line of a job that starts the step
// with the given name prefix, or -1.
func stepIndex(job []string, prefix string) int {
	return slices.IndexFunc(job, func(l string) bool {
		return strings.HasPrefix(strings.TrimSpace(l), "- name: "+prefix)
	})
}

// stepLines returns the lines of the step that starts at index i.
func stepLines(job []string, i int) []string {
	end := i + 1
	for end < len(job) && !strings.HasPrefix(strings.TrimSpace(job[end]), "- name: ") {
		end++
	}

	return job[i:end]
}

func hasLine(lines []string, sub string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
}

// signatureStepProblems returns why the job release of release.yml would not
// back CLM-release-signature-verification: the verification step must exist,
// verify the keyless signature, the checksums and the SBOMs, and come before
// the step that creates the draft.
func signatureStepProblems(data string) []string {
	job, ok := jobBlocks(data)["release"]
	if !ok {
		return []string{"release.yml has no job release"}
	}

	verify := stepIndex(job, "Verify the signature, the checksums and the SBOMs against the built files")
	draft := stepIndex(job, "Create the release as a draft")

	if verify < 0 {
		return []string{"job release has no step that verifies the signature, the checksums and the SBOMs"}
	}

	var problems []string

	step := stepLines(job, verify)
	for _, want := range []string{
		"cosign verify-blob --bundle checksums.txt.sigstore.json",
		"--certificate-identity \"https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/$GITHUB_REF_NAME\"",
		"sha256sum --check --strict checksums.txt",
		"test -s \"$archive.spdx.json\"",
	} {
		if !hasLine(step, want) {
			problems = append(problems, "verification step does not run "+want)
		}
	}

	if hasLine(step, "continue-on-error") {
		problems = append(problems, "verification step tolerates its failure")
	}

	if draft < 0 || draft < verify {
		problems = append(problems, "job release does not create the draft after the verification step")
	}

	return problems
}

// timeLimitProblems returns why install-matrix.yml would not back
// CLM-install-matrix-time-limit: the job install runs on five platforms and
// fails a cell whose installation and scan take 300 seconds or more.
func timeLimitProblems(data string) []string {
	job, ok := jobBlocks(data)["cell"]
	if !ok || !hasLine(job, "name: install (${{ matrix.platform }})") {
		return []string{"install-matrix.yml has no job install"}
	}

	var problems []string

	platforms := 0

	for _, l := range job {
		if strings.HasPrefix(strings.TrimSpace(l), "- { key: ") && strings.Contains(l, " platform: ") {
			platforms++
		}
	}

	if platforms != 5 {
		problems = append(problems, "install matrix does not list five platforms")
	}

	if !hasLine(job, `[ "$sum" -lt 300 ] || {`) || !hasLine(job, `cell_time "$want"`) {
		problems = append(problems, "install job does not fail a cell at 300 seconds")
	}

	if hasLine(job, "continue-on-error") {
		problems = append(problems, "install job tolerates a failure")
	}

	return problems
}

// TestJobBackingsHoldTheirSteps: the two rows whose backing is a job are
// backed by what the job does, not only by its name. Removing the signature
// verification before the draft, or the 300-second limit of the install
// matrix, fails this test, which testdata/required-tests.yaml lists and the
// release job needs through required-tests.
func TestJobBackingsHoldTheirSteps(t *testing.T) {
	t.Parallel()

	release, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}

	matrix, err := os.ReadFile("../../../.github/workflows/install-matrix.yml")
	if err != nil {
		t.Fatal(err)
	}

	for _, problem := range append(signatureStepProblems(string(release)), timeLimitProblems(string(matrix))...) {
		t.Error(problem)
	}

	verifyName := "- name: Verify the signature, the checksums and the SBOMs against the built files"

	for name, sabotage := range map[string]string{
		"step removed":    strings.Replace(string(release), verifyName, "- name: Inspect the files", 1),
		"no verify-blob":  strings.Replace(string(release), "cosign verify-blob --bundle checksums.txt.sigstore.json", "cosign version", 1),
		"no checksums":    strings.Replace(string(release), "checksums.txt\n          sha256sum --check --strict checksums.txt\n", "checksums.txt\n          true\n", 1),
		"no draft":        strings.Replace(string(release), "- name: Create the release as a draft", "- name: Publish", 1),
		"tolerated":       strings.Replace(string(release), verifyName, verifyName+"\n        continue-on-error: true", 1),
		"no release job":  strings.Replace(string(release), "\n  release:\n", "\n  publish:\n", 1),
		"draft too early": "jobs:\n  release:\n    steps:\n      - name: Create the release as a draft\n      - " + strings.TrimPrefix(verifyName, "- ") + "\n",
	} {
		if len(signatureStepProblems(sabotage)) == 0 {
			t.Errorf("release.yml, %s: no problem found", name)
		}
	}

	for name, sabotage := range map[string]string{
		"limit removed":  strings.Replace(string(matrix), `[ "$sum" -lt 300 ] || {`, `[ "$sum" -lt 900 ] || {`, 1),
		"never called":   strings.Replace(string(matrix), `cell_time "$want"`, `true "$want"`, 1),
		"four platforms": strings.Replace(string(matrix), "- { key: windows_x64,", "# { key: windows_x64,", 1),
		"tolerated":      strings.Replace(string(matrix), "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    continue-on-error: true\n", 1),
		"no job":         strings.Replace(string(matrix), "\n  cell:\n", "\n  other:\n", 1),
	} {
		if len(timeLimitProblems(sabotage)) == 0 {
			t.Errorf("install-matrix.yml, %s: no problem found", name)
		}
	}
}
