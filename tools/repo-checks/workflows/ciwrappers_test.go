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
	if strings.Contains(commands, "--snapshot-key") {
		t.Fatal("production uses snapshot trust")
	}
	for _, job := range w.Jobs {
		if job.Permissions["id-token"] == "write" && job.Environment != "release" {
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
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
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

// The release verifies its own signatures with the exact identity of the requested
// tag, as the wrapper generator and the published commands do: no pattern.
func TestReleaseVerifiesExactTagIdentity(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, `--certificate-identity-regexp '^https://github\.com/secruna/secruna/`) {
		t.Fatal("release.yml verifies its own signatures with an identity pattern")
	}
	exact := `--certificate-identity "https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/$GITHUB_REF_NAME"`
	// checksums in the release job and the installer
	if got := strings.Count(text, exact); got != 2 {
		t.Fatalf("exact identity in %d checksum and installer verifications, want 2", got)
	}
	// the npm job's check of the published checksums, on a tag push or a channels-only dispatch
	channel := `--certificate-identity "https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/$TAG"`
	if got := strings.Count(text, channel); got != 1 {
		t.Fatalf("exact identity in %d npm verifications, want 1", got)
	}
}
