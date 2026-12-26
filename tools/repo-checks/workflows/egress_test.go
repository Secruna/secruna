// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// cosignCall finds the subcommand of every cosign call in a workflow; an option
// glued to the subcommand (verify--certificate-identity) is one word here.
var cosignCall = regexp.MustCompile(`bin/cosign ([a-z][^\s"']*)`)

// Every cosign call of the release workflows names a subcommand that cosign
// knows: an unknown one fails the step after images are already pushed.
func TestCosignCallsNameKnownSubcommands(t *testing.T) {
	t.Parallel()

	known := []string{"attest", "generate-key-pair", "sign", "sign-blob", "verify", "verify-attestation", "verify-blob"}

	for _, file := range []string{signingTree + "/" + signingFile, ".github/workflows/release.yml"} {
		text := readRepositoryFile(t, file)
		calls := cosignCall.FindAllStringSubmatch(text, -1)

		if len(calls) == 0 {
			t.Fatalf("%s: no cosign call: the test would prove nothing", file)
		}

		for _, call := range calls {
			if !slices.Contains(known, call[1]) {
				t.Errorf("%s: cosign subcommand %q is not one of %q", file, call[1], known)
			}
		}
	}

	if !slices.Contains(cosignCall.FindStringSubmatch("bin/cosign verify--certificate-identity-regexp x"), "verify--certificate-identity-regexp") {
		t.Fatal("a glued option is not read as part of the subcommand")
	}
}

// egressLists returns the allowed-endpoints values of the harden-runner steps
// of one job, after the mode selection is split into its two lists.
func egressLists(t *testing.T, job modeJob) (public, private []string, steps int) {
	t.Helper()

	for _, step := range job.Steps {
		if !strings.HasPrefix(step.Uses, "step-security/harden-runner@") {
			continue
		}

		steps++
		endpoints := fmt.Sprint(step.With["allowed-endpoints"])

		if pub, priv, ok := workflows.ModeEgress(endpoints); ok {
			public, private = append(public, pub), append(private, priv)

			continue
		}

		public, private = append(public, endpoints), append(private, endpoints)
	}

	return public, private, steps
}

// The release job of the signing workflow has one harden-runner step with no
// condition, whose list follows the release mode: an action's pre step ignores
// the step's if, so a second step would install its list in both modes. Every
// job that may sign keyless reaches the Sigstore timestamp authority, and
// every job that pulls from Docker Hub reaches its S3 blob host.
func TestReleaseEgressFollowsTheModeAndAllowsTheSigningHosts(t *testing.T) {
	t.Parallel()

	w := releaseModeWorkflow(t)

	release := w.Jobs["release"]
	public, private, steps := egressLists(t, release)

	if steps != 1 || len(public) != 1 {
		t.Fatalf("job release: %d harden-runner steps, want one whose list follows the mode", steps)
	}

	for _, step := range release.Steps {
		if strings.HasPrefix(step.Uses, "step-security/harden-runner@") && strings.TrimSpace(step.If) != "" {
			t.Errorf("job release: the harden-runner step has the condition %q; its pre step ignores it", step.If)
		}
	}

	if public[0] == private[0] || strings.Contains(private[0], "ghcr.io") || !strings.Contains(public[0], "ghcr.io") {
		t.Errorf("job release: the public and private lists are not selected by the mode\npublic: %s\nprivate: %s", public[0], private[0])
	}

	ids := make([]string, 0, len(w.Jobs))
	for id := range w.Jobs {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	keyless, docker := 0, 0

	for _, id := range ids {
		lists, _, _ := egressLists(t, w.Jobs[id])
		for _, list := range lists {
			hosts := strings.Fields(list)

			if slices.Contains(hosts, "fulcio.sigstore.dev:443") {
				keyless++

				if !slices.Contains(hosts, "timestamp.sigstore.dev:443") {
					t.Errorf("job %s signs keyless without timestamp.sigstore.dev:443", id)
				}
			}

			if slices.Contains(hosts, "production.cloudfront.docker.com:443") {
				docker++

				if !slices.Contains(hosts, "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443") {
					t.Errorf("job %s pulls from Docker Hub without its S3 blob host", id)
				}
			}
		}
	}

	if keyless < 3 || docker < 3 {
		t.Fatalf("keyless lists %d, Docker Hub lists %d: the release, npm-publish and ciwrappers jobs, and the build, release and npm-publish jobs, were not all read", keyless, docker)
	}
}

// releaseStepHosts are the hosts that a step of the release workflows contacts
// beyond the common ones, by the text that names the operation in its script.
// A blocked host fails the job closed, after the archives are built.
func releaseStepHosts() map[string][]string {
	return map[string][]string{
		// Assets go to the upload host, not to api.github.com.
		"gh release create ": {"api.github.com:443", "uploads.github.com:443"},
		// Keyless: the job's OIDC token, the certificate, the log and the trust root.
		"bin/cosign sign-blob --yes --bundle ": {"*.actions.githubusercontent.com:443", "fulcio.sigstore.dev:443", "rekor.sigstore.dev:443", "tuf-repo-cdn.sigstore.dev:443"},
		// An identity check reads the trust root.
		"--certificate-identity-regexp ": {"tuf-repo-cdn.sigstore.dev:443"},
	}
}

// missingStepHosts returns "<operation>: <host>" for each host that the script
// of a step needs and the endpoint list lacks, sorted.
func missingStepHosts(script, endpoints string) []string {
	var missing []string

	allowed := strings.Fields(endpoints)

	for operation, hosts := range releaseStepHosts() {
		if !strings.Contains(script, operation) {
			continue
		}

		for _, host := range hosts {
			if !slices.Contains(allowed, host) {
				missing = append(missing, operation+": "+host)
			}
		}
	}

	slices.Sort(missing)

	return missing
}

// Every job that creates the draft release, signs keyless or checks a signer
// identity allows the hosts of that operation, in the list of each mode in
// which the step runs.
func TestReleaseStepsReachTheirHosts(t *testing.T) {
	t.Parallel()

	seen := map[string]int{}

	for id, job := range releaseModeWorkflow(t).Jobs {
		public, private, _ := egressLists(t, job)

		for _, step := range job.Steps {
			lists := map[string][]string{"public": public, "private": private}
			// A step or job of one mode only is checked against the list of that mode.
			condition := job.If + " " + step.If
			if strings.Contains(condition, "vars.RELEASE_MODE == 'public'") {
				delete(lists, "private")
			}

			if strings.Contains(condition, "vars.RELEASE_MODE == 'private'") {
				delete(lists, "public")
			}

			for operation := range releaseStepHosts() {
				if strings.Contains(step.Run, operation) {
					seen[operation]++
				}
			}

			for mode, endpoints := range lists {
				if len(endpoints) == 0 {
					t.Errorf("job %s has no %s endpoint list", id, mode)
				}

				for _, list := range endpoints {
					for _, missing := range missingStepHosts(step.Run, list) {
						t.Errorf("job %s, %s mode: %s is not allowed", id, mode, missing)
					}
				}
			}
		}
	}

	for operation := range releaseStepHosts() {
		if seen[operation] == 0 {
			t.Errorf("no step runs %q: its hosts are not checked", operation)
		}
	}

	// Negative control: a list without the upload host is reported.
	want := []string{"gh release create : uploads.github.com:443"}
	if got := missingStepHosts(`gh release create "$TAG" --draft`, "github.com:443 api.github.com:443"); !slices.Equal(got, want) {
		t.Fatalf("missing hosts = %q, want %q", got, want)
	}
}

// Every job that verifies a provenance attestation allows all of its hosts in
// the list of the mode it runs in; a missing one fails after the archives are
// signed (v0.1.2-rc.1: the bundle storage was blocked).
func TestProvenanceVerifyReachesItsHosts(t *testing.T) {
	t.Parallel()

	// The Sigstore and GitHub TUF trust roots, the attestation list and GitHub's bundle storage.
	attestationHosts := []string{"api.github.com:443", "tuf-repo-cdn.sigstore.dev:443", "tuf-repo.github.com:443", "tmaproduction.blob.core.windows.net:443"}
	w := releaseModeWorkflow(t)
	jobs := 0

	for id, job := range w.Jobs {
		verifies := false

		for _, step := range job.Steps {
			if strings.Contains(step.Run, "gh attestation verify") {
				verifies = true
			}
		}

		if !verifies {
			continue
		}

		jobs++
		public, _, _ := egressLists(t, job)

		for _, list := range public {
			hosts := strings.Fields(list)
			for _, host := range attestationHosts {
				if !slices.Contains(hosts, host) {
					t.Errorf("job %s verifies a provenance attestation without %s", id, host)
				}
			}
		}
	}

	if jobs == 0 {
		t.Fatal("no job runs gh attestation verify: the test would prove nothing")
	}
}

// Rule W12 in the product repository: a workflow that starts only when it is
// called and names the environment release is refused, whatever it signs. The
// exemption holds only for a tree of reusable workflows only (the tree of
// Secruna/release-workflows), never next to ci.yml.
func TestReleaseEnvironmentOutsideTheSigningTreeIsRefused(t *testing.T) {
	t.Parallel()

	if got := rulesOf(workflows.Check(".github/workflows/sign.yml", goodSigner, nil)); !slices.Contains(got, workflows.RuleEnvironment) {
		t.Errorf("a called workflow of the product repository that names the environment release: rules = %q, want %q", got, workflows.RuleEnvironment)
	}

	if got := workflows.CheckSigning(signingFile, goodSigner, nil); len(got) != 0 {
		t.Errorf("the signing workflow in its own tree: violations = %v, want none", got)
	}

	caller := goodWorkflow + "  sign:\n    uses: ./.github/workflows/sign.yml\n"

	code, out := checkTree(t, map[string]string{".github/workflows/ci.yml": caller, ".github/workflows/sign.yml": goodSigner})
	if code != kit.ExitViolation || !regexp.MustCompile(`(?m)^\.github/workflows/sign\.yml:\d+: W12 `).MatchString(out) {
		t.Errorf("a product tree with a called workflow that names the environment release: exit code %d, want %d and rule W12 on sign.yml\n%s", code, kit.ExitViolation, out)
	}

	if code, out := checkTree(t, map[string]string{signingFile: goodSigner}); code != kit.ExitClean {
		t.Errorf("a tree of the signing workflow alone: exit code %d, want %d\n%s", code, kit.ExitClean, out)
	}
}
