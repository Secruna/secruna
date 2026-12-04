// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const switchExpression = `${{ fromJSON(github.event.pull_request.head.repo.fork && '"ubuntu-24.04"' || vars.LINUX_RUNNER || '"ubuntu-24.04"') }}`

func TestLinuxRunnerExpression(t *testing.T) {
	for _, tc := range []struct {
		name, runner, file, extra string
		refused                   bool
	}{
		{"ci", switchExpression, "ci.yml", "", false},
		{"security", switchExpression, "security.yml", "", false},
		{"names", switchExpression, "names.yml", "", false},
		{"unknown variable", "${{ vars.X }}", "ci.yml", "", true},
		{"different variable", strings.Replace(switchExpression, "LINUX_RUNNER", "X", 1), "ci.yml", "", true},
		{"different fallback", strings.Replace(switchExpression, "ubuntu-24.04", "ubuntu-latest", 1), "ci.yml", "", true},
		{"no fork guard", "${{ fromJSON(vars.LINUX_RUNNER || '\"ubuntu-24.04\"') }}", "ci.yml", "", true},
		{"fork guard to self-hosted", strings.Replace(switchExpression, "fork && '\"ubuntu-24.04\"'", "fork && vars.LINUX_RUNNER", 1), "ci.yml", "", true},
		{"different case", strings.Replace(switchExpression, "fromJSON", "fromJson", 1), "ci.yml", "", true},
		{"no fallback", "${{ fromJSON(vars.LINUX_RUNNER) }}", "ci.yml", "", true},
		{"suffix", switchExpression + "-extra", "ci.yml", "", true},
		{"platforms", switchExpression, "platforms.yml", "", true},
		{"release", switchExpression, "release.yml", "", true},
		{"deploy", switchExpression, "deploy.yml", "", true},
		{"signing", switchExpression, "ci.yml", "    name: sign\n", true},
		{"services", switchExpression, "ci.yml", "    services:\n      db:\n        image: postgres\n", true},
		{"container", switchExpression, "ci.yml", "    container: golang:1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := strings.Replace(goodWorkflow, "runs-on: ubuntu-24.04", "runs-on: "+tc.runner, 1)
			content = strings.Replace(content, "    name: test\n", tc.extra, 1)
			violations := workflows.Check(tc.file, content, workflows.AllowedActions(governance))
			found := false
			for _, v := range violations {
				if v.Rule == workflows.RuleRunner {
					found = true
					if !strings.Contains(v.Text, "job test:") {
						t.Errorf("runner violation does not name job test: %v", v)
					}
				}
			}
			if found != tc.refused || (!tc.refused && len(violations) != 0) {
				t.Fatalf("violations = %v, want runner refusal = %v", violations, tc.refused)
			}
		})
	}
}
