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
	if job.If != "${{ vars.RELEASE_MODE == 'public' }}" || job.Environment != "release" {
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
	for _, required := range []string{"--json isDraft", "--pattern ciwrappers.json", "--tag \"$GITHUB_REF_NAME\"", "tools/gen/ciwrappers/package.sh", "--dry-run", "--cosign bin/cosign"} {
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
