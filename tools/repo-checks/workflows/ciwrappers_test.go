// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

func TestWrapperReleaseBoundary(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			If          string
			Needs       []string
			Environment string
			Uses        string
			Permissions map[string]string
			Env         map[string]string
			Strategy    struct{ Matrix struct{ System []string } }
			Steps       []struct {
				Name, Run, Uses string
				Env             map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["ciwrappers"]
	if !ok {
		t.Fatal("missing wrapper preparation jobs")
	}
	if job.If != workflows.ChannelGuard("ciwrappers", job.Needs) || job.Environment != "release" {
		t.Fatal("signing-capable preparation requires public mode and release approval")
	}
	if job.Env["RELEASE_MODE"] != "${{ vars.RELEASE_MODE }}" {
		t.Fatal("packaging must receive the configured release mode")
	}
	if !reflect.DeepEqual(job.Strategy.Matrix.System, []string{"gitlab", "azure", "bitbucket", "circleci"}) {
		t.Fatal("missing wrapper job")
	}
	if !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "read", "id-token": "write"}) {
		t.Fatal("unexpected preparation permissions")
	}
	commands := ""
	for _, step := range job.Steps {
		commands += step.Run + "\n"
		for _, value := range step.Env {
			if strings.Contains(value, "secrets.") {
				t.Fatal("preparation uses secrets")
			}
		}
	}
	for _, required := range []string{"--json isDraft", "--pattern ciwrappers.json", "--tag \"$TAG\"", "tools/gen/ciwrappers/package.sh", "--dry-run", "--cosign bin/cosign"} {
		if !strings.Contains(commands, required) {
			t.Fatalf("missing preparation boundary: %s", required)
		}
	}
	// The pinned CircleCI CLI is checked against its SHA-256 before it is installed, and the
	// packages are signed under the ref of the run: the tag on a push, main on a dispatch.
	cli := map[string]string{}
	signerRef := ""
	for _, step := range job.Steps {
		if step.Env["CLI_VERSION"] != "" {
			cli = step.Env
		}
		if ref, ok := step.Env["WRAPPER_SIGNER_REF"]; ok {
			signerRef = ref
		}
	}
	if cli["CLI_VERSION"] != "0.1.31151" || cli["CLI_SHA256"] != "682d6e63cab8109d09dd456942ff10a3ef2c57a02d0f14ad37a509e7e5825070" ||
		!strings.Contains(commands, `sha256sum --check --strict`) {
		t.Fatalf("the CircleCI CLI is not the pinned, checked one: %v", cli)
	}
	if signerRef != "${{ github.ref }}" {
		t.Fatalf("WRAPPER_SIGNER_REF = %q, want the ref of the run", signerRef)
	}
	if strings.Contains(commands, "--snapshot-key") {
		t.Fatal("production uses snapshot trust")
	}
	for _, job := range w.Jobs {
		// A job that calls the signing workflow cannot name an environment; the jobs of that
		// workflow name the environment release themselves (TestSigningJobsNeedReleaseApproval).
		if job.Permissions["id-token"] == "write" && job.Environment != "release" && !strings.HasPrefix(job.Uses, workflows.SigningWorkflow+"@") {
			t.Fatal("production signing identity requires release approval")
		}
		for _, step := range job.Steps {
			for _, publish := range []string{"tfx extension publish", "orb publish", "gitlab.com/secruna", "docker push secruna/scan-pipe"} {
				if strings.Contains(step.Run, publish) && (!strings.HasPrefix(job.Environment, "publish-") || job.If != "${{ vars.RELEASE_MODE == 'public' }}") {
					t.Fatal("wrapper publication outside owner environment")
				}
			}
		}
	}
	policy, err := os.ReadFile("../../../" + workflows.PolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := workflows.Check("release.yml", string(data), workflows.AllowedActions(string(policy))); len(got) != 0 {
		t.Fatalf("workflow violations: %v", got)
	}
}

// The private dry run reaches no package registry: no Node, no npm, no wrapper
// packaging. Snapshot wrapper rehearsals run on a prepared host, not here.
func TestPrivateSelfTestHasNoPackageEgress(t *testing.T) {
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			Steps []struct {
				Run, Uses string
				With      map[string]any
			}
		}
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["private-self-test"]
	if !ok || len(job.Steps) == 0 {
		t.Fatal("missing private-self-test")
	}
	for _, step := range job.Steps {
		endpoints, _ := step.With["allowed-endpoints"].(string)
		for _, banned := range []string{"registry.npmjs.org", "nodejs.org", "ghcr.io"} {
			if strings.Contains(endpoints, banned) {
				t.Errorf("private-self-test egress allows %s", banned)
			}
		}
		if strings.Contains(step.Uses, "setup-node") || strings.Contains(step.Run, "pnpm") || strings.Contains(step.Run, "tools/gen/ciwrappers") {
			t.Errorf("private-self-test runs package tooling: %s%s", step.Uses, step.Run)
		}
	}
}

// The signing workflow verifies its own signatures as the published commands do: with
// the identity of the reusable workflow at a commit, the calling repository and the
// requested tag. The identity of release.yml, which signed before, is refused everywhere
// in both workflows.
func TestReleaseVerifiesExactTagIdentity(t *testing.T) {
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	published := `--certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$' \` + "\n" +
		`            --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "refs/tags/$GITHUB_REF_NAME" \`
	if got := strings.Count(text, published); got != 2 {
		t.Fatalf("published identity, calling repository and tag in %d checksum and installer verifications, want 2", got)
	}
	caller := readRepositoryFile(t, ".github/workflows/release.yml")
	// The channel jobs of release.yml read the tag from TAG: on a tag push or a channels-only dispatch.
	channel := strings.Replace(published, "$GITHUB_REF_NAME", "$TAG", 1)
	if got := strings.Count(caller, channel); got != 1 {
		t.Fatalf("published identity, calling repository and tag in %d verifications of job npm-publish, want 1", got)
	}
	for name, workflow := range map[string]string{"build-sign.yml": text, "release.yml": caller} {
		if strings.Contains(workflow, "/workflows/release.yml@") || strings.Contains(workflow, `/workflows/release\.yml@`) || strings.Contains(workflow, "@refs/tags/") {
			t.Errorf("%s names the identity of release.yml or of a tag of the signing workflow", name)
		}
	}
}

// Every job of the signing workflow that may request the signing identity waits for the
// approval of the environment release.
func TestSigningJobsNeedReleaseApproval(t *testing.T) {
	jobs := releaseModeWorkflow(t).Jobs
	var w struct {
		Jobs map[string]struct {
			Environment string
			Permissions map[string]string
		}
	}
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	if w.Jobs["release"].Permissions["id-token"] != "write" || w.Jobs["release"].Permissions["attestations"] != "write" || jobs["release"].Environment != "release" {
		t.Fatal("job release of the signing workflow must hold the signing permissions in the environment release")
	}
	for id, job := range w.Jobs {
		if id != "release" && (job.Permissions["id-token"] != "" || job.Permissions["attestations"] != "" || job.Permissions["packages"] != "") {
			t.Errorf("job %s of the signing workflow holds a signing or publishing permission", id)
		}
	}
}
