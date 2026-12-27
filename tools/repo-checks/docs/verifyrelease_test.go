// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// signingWorkflow is the source of the workflow that signs a release;
// release.yml calls the published copy at a commit.
const signingWorkflow = "tools/release-workflows/.github/workflows/build-sign.yml"

// verifyStep starts the step of signingWorkflow that verifies a public release
// before its draft exists.
const verifyStep = "- name: Verify the signature, the checksums and the SBOMs against the built files"

// readmePointer is the sentence of SECURITY.md that names the README section
// and the commands a reader finds there.
var readmePointer = regexp.MustCompile(`See "([^"]+)" in the README for the cosign, attestation and checksum commands\.`)

// verifyCommands returns the commands of lines that verify a signature, a
// checksum list or an attestation, in order and with single blanks.
func verifyCommands(lines []string) []string {
	var out []string

	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		for _, prefix := range []string{"cosign verify-blob ", "sha256sum --check ", "gh attestation verify "} {
			if strings.HasPrefix(line, prefix) {
				out = append(out, line)
			}
		}
	}

	return out
}

// verificationProblems checks that SECURITY.md points to a section of the
// README and that the section's shell block is the verification of the signing
// workflow. Four differences are expected: the reader's cosign is on the PATH,
// the README does not bind the signature to a tag, the reader has not
// downloaded every archive, and the archive name is a placeholder.
func verificationProblems(security, readme, signer string) []string {
	pointer := readmePointer.FindStringSubmatch(security)
	if pointer == nil {
		return []string{"SECURITY.md does not point to the verification commands of the README"}
	}

	section, err := Between("\n"+readme+"\n## end\n", "## "+pointer[1], "## ")
	if err != nil {
		return []string{fmt.Sprintf("README.md has no section %q, which SECURITY.md names", pointer[1])}
	}

	block, err := Between(section, "```sh", "```")
	if err != nil {
		return []string{fmt.Sprintf("the README section %q has no shell block", pointer[1])}
	}

	step, err := Between(signer, verifyStep, "- name: ")
	if err != nil {
		return []string{"the signing workflow has no verification step"}
	}

	want := verifyCommands(logical(strings.NewReplacer(
		"../../bin/cosign ", "cosign ",
		` --certificate-github-workflow-ref "refs/tags/$GITHUB_REF_NAME"`, "",
		"--strict checksums.txt", "--strict --ignore-missing checksums.txt",
		`"$archive"`, "secruna_<version>_<os>_<arch>.tar.gz",
	).Replace(step)))
	if len(want) != 3 {
		return []string{fmt.Sprintf("the signing workflow has %d verification commands, want 3: %q", len(want), want)}
	}

	var got []string
	for _, line := range logical(block) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}

	if diff := cmp.Diff(want, got); diff != "" {
		return []string{fmt.Sprintf("README verification commands differ from the signing workflow (-workflow +README):\n%s", diff)}
	}

	return nil
}

// TestReleaseVerificationMatchesSigningWorkflow checks that the README section
// SECURITY.md names exists and gives the cosign, checksum and attestation
// commands that the signing workflow runs on a public release (SEC-145).
func TestReleaseVerificationMatchesSigningWorkflow(t *testing.T) {
	for _, problem := range verificationProblems(read(t, "SECURITY.md"), read(t, "README.md"), read(t, signingWorkflow)) {
		t.Error(problem)
	}
}

// TestReleaseVerificationComparisonFails proves that a lost pointer, section or
// command and a changed signer on either side are found.
func TestReleaseVerificationComparisonFails(t *testing.T) {
	security, readme, signer := read(t, "SECURITY.md"), read(t, "README.md"), read(t, signingWorkflow)

	if problems := verificationProblems(security, readme, signer); len(problems) > 0 {
		t.Fatalf("the unchanged files must match before a mutation can count: %v", problems)
	}

	const checksum = "sha256sum --check --strict --ignore-missing checksums.txt\n"

	for name, files := range map[string][3]string{
		"SECURITY.md pointer":      {strings.Replace(security, `See "Verifying a release"`, "See the notes", 1), readme, signer},
		"SECURITY.md section name": {strings.Replace(security, `See "Verifying a release"`, `See "Checking a release"`, 1), readme, signer},
		"README heading":           {security, strings.Replace(readme, "## Verifying a release", "## Checking a release", 1), signer},
		"README missing command":   {security, strings.Replace(readme, checksum, "", 1), signer},
		"README extra command":     {security, strings.Replace(readme, checksum, checksum+"sh install-ci.sh\n", 1), signer},
		"README cosign identity":   {security, strings.Replace(readme, `release-workflows/\.github`, `secruna/\.github`, 1), signer},
		"README attestation": {
			security, strings.Replace(readme, "--signer-workflow Secruna/release-workflows/", "--signer-workflow Secruna/secruna/", 1), signer,
		},
		"workflow issuer": {
			security, readme, strings.ReplaceAll(signer, "--certificate-oidc-issuer https://token.actions.githubusercontent.com", "--certificate-oidc-issuer https://example.com"),
		},
		"workflow step": {security, readme, strings.Replace(signer, verifyStep, "- name: Verify", 1)},
	} {
		if files == [3]string{security, readme, signer} {
			t.Errorf("%s: the mutation did not apply", name)
		} else if len(verificationProblems(files[0], files[1], files[2])) == 0 {
			t.Errorf("%s: no problem found, want one", name)
		}
	}
}
