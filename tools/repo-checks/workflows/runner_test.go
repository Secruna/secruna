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

// Forms that hide the runner from a reader of plain runs-on lines are refused, with the job named.
func TestRunnerIsReadable(t *testing.T) {
	const hosted = "    runs-on: ubuntu-24.04\n"
	matrix := func(strategy string) string { return "    runs-on: ${{ matrix.runner }}\n" + strategy }
	for _, tc := range []struct {
		name, old, replacement, job string // job "" means accepted
	}{
		{"literal matrix", hosted, matrix("    strategy:\n      matrix:\n        include:\n          - runner: ubuntu-24.04\n"), ""},
		{"quoted label", hosted, "    runs-on: \"ubuntu-24.04\"\n", ""},
		{"expression in a matrix entry", hosted, matrix("    strategy:\n      matrix:\n        include:\n          - runner: ${{ vars.X }}\n"), "test"},
		{"expression in a flow matrix", hosted, matrix("    strategy: { matrix: { runner: [\"${{ vars.X }}\"] } }\n"), "test"},
		{"matrix from an expression", hosted, matrix("    strategy:\n      matrix: ${{ fromJSON(vars.X) }}\n"), "test"},
		{"matrix under a quoted key", hosted, matrix("    \"strategy\":\n      matrix:\n        runner: [\"${{ vars.X }}\"]\n"), "test"},
		{"block scalar", hosted, "    runs-on: >-\n      ${{ vars.X }}\n", "test"},
		{"list over two lines", hosted, "    runs-on: [\n      \"${{ vars.X }}\"]\n", "test"},
		{"value on the next line", hosted, "    runs-on:\n      ${{ vars.X }}\n", "test"},
		{"quoted key", hosted, "    \"runs-on\": ${{ vars.X }}\n", "test"},
		{"space before the colon", hosted, "    runs-on : ${{ vars.X }}\n", "test"},
		{"no runner", hosted, "", "test"},
		{"flow mapping", "jobs:\n", "jobs:\n  flow: { runs-on: \"${{ vars.X }}\" }\n", "flow"},
		{"quoted job key", "jobs:\n", "jobs:\n  \"quoted\":\n    runs-on: ${{ vars.X }}\n", "quoted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the good workflow does not contain %q", tc.old)
			}
			assertRunnerRefusal(t, strings.Replace(goodWorkflow, tc.old, tc.replacement, 1), tc.job)
		})
	}
}

// A job that starts Docker, sudo or a new namespace, or that releases or signs, cannot take the self-hosted
// alternative, whatever its name says.
func TestHostedOnlyCommands(t *testing.T) {
	for _, tc := range []struct {
		name, step string
		hostedOnly bool
	}{
		{"docker", "- run: docker compose config --quiet", true},
		{"docker in a script", "- run: |\n          set -eu\n          if true; then exec docker run --rm acme; fi", true},
		{"docker as an argument of xargs", "- run: cat ids | xargs --no-run-if-empty docker rm", true},
		{"sudo", "- run: FOO=1 sudo apt-get update", true},
		{"namespace", "- run: unshare --net make check", true},
		{"signing", "- run: cosign sign-blob checksums.txt", true},
		{"attestation", "- uses: actions/attest@" + sha + " # v1.0.0", true},
		{"release build", "- run: bin/goreleaser release --clean", true},
		{"word in an argument", "- run: make archives SKIP=docker && echo 'sudo docker'", false},
		{"look-up", "- run: command -v docker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosted := strings.Replace(goodWorkflow, "- run: make check # gates", tc.step, 1)
			assertRunnerRefusal(t, hosted, "")
			job := ""
			if tc.hostedOnly {
				job = "test"
			}
			assertRunnerRefusal(t, strings.Replace(hosted, "runs-on: ubuntu-24.04", "runs-on: "+switchExpression, 1), job)
			assertRunnerRefusal(t, strings.Replace(hosted, "runs-on: ubuntu-24.04", ephemeral, 1), job)
		})
	}
}

// A release, signing, publishing or deployment job is known by what starts it
// and what it may do, not only by its name: no case here names one.
func TestCheckRefusesTheEphemeralRunnerInAReleaseJobOfAnyName(t *testing.T) {
	t.Parallel()

	const (
		triggers    = "on:\n  push:\n    branches: [main]\n  pull_request:\n"
		trigger     = "  pull_request:\n"
		permissions = "      contents: read\n"
		command     = "make check # gates"
	)

	for name, tc := range map[string]struct {
		file, old, replacement string
		refused                bool
	}{
		"called by another workflow":     {"build.yml", trigger, "  workflow_call:\n", true},
		"called, with inputs":            {"build.yml", trigger, "  workflow_call:\n    inputs:\n      x:\n        type: string\n", true},
		"called, triggers in flow style": {"build.yml", triggers, "on: [push, workflow_call]\n", true},
		"called, one trigger":            {"build.yml", triggers, "on: workflow_call\n", true},
		"called, escaped trigger":        {"build.yml", trigger, "  \"workflow_c\\x61ll\":\n", true},
		"started by a tag":               {"build.yml", "    branches: [main]\n", "    tags: [\"v*\"]\n", true},
		"started by a release":           {"build.yml", trigger, "  release:\n", true},
		"started by a deployment":        {"build.yml", trigger, "  deployment:\n", true},
		"environment":                    {"ci.yml", "    permissions:\n", "    environment: prod\n    permissions:\n", true},
		"environment as a mapping":       {"ci.yml", "    permissions:\n", "    environment:\n      name: prod\n    permissions:\n", true},
		"writes contents":                {"ci.yml", permissions, "      contents: write\n", true},
		"writes packages":                {"ci.yml", permissions, "      packages: write\n", true},
		"signing identity":               {"ci.yml", permissions, "      id-token: write\n", true},
		"writes an unknown scope":        {"ci.yml", permissions, "      something-new: write\n", true},
		"writes everything":              {"ci.yml", "    permissions:\n" + permissions, "    permissions: write-all\n", true},
		"signs":                          {"ci.yml", command, "cosign sign-blob --yes x", true},
		"signs, folded command":          {"ci.yml", command, ">\n          cosign\n          sign-blob --yes x", true},
		"publishes a package":            {"ci.yml", command, "npm publish", true},
		"creates a release":              {"ci.yml", command, "gh release create v1", true},
		// What an ordinary job may keep.
		"comments on a pull request":     {"ci.yml", permissions, "      pull-requests: write\n", false},
		"environment of the fork design": {"names.yml", "    permissions:\n", "    environment: names\n    permissions:\n", false},
		"ignores tags":                   {"ci.yml", "    branches: [main]\n", "    tags-ignore: [\"v*\"]\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the good workflow does not contain %q", tc.old)
			}

			hosted := strings.Replace(goodWorkflow, tc.old, tc.replacement, 1)

			for _, runner := range []string{ephemeral, "runs-on: " + switchExpression} {
				content := strings.Replace(hosted, "runs-on: ubuntu-24.04", runner, 1)
				if got := runnerViolations(tc.file, content); (len(got) > 0) != tc.refused {
					t.Errorf("%s: runner violations = %v, want refusal = %v", runner, got, tc.refused)
				}
			}

			// The same job on a GitHub-hosted runner is no concern of rule W7.
			if got := runnerViolations(tc.file, hosted); len(got) != 0 {
				t.Errorf("GitHub-hosted: runner violations = %v, want none", got)
			}
		})
	}
}

// assertRunnerRefusal checks that rule W7 refuses the workflow and names the job, or, with no job, accepts it.
func assertRunnerRefusal(t *testing.T, content, job string) {
	t.Helper()
	var texts []string
	for _, v := range workflows.Check("ci.yml", content, workflows.AllowedActions(governance)) {
		if v.Rule == workflows.RuleRunner {
			texts = append(texts, v.Text)
		}
	}
	if job == "" {
		if len(texts) != 0 {
			t.Errorf("refused: %q", texts)
		}
		return
	}
	if !strings.Contains(strings.Join(texts, "\n"), "job "+job+":") {
		t.Errorf("runner violations = %q, want one that names job %s", texts, job)
	}
}

func runnerViolations(file, content string) []workflows.Violation {
	var found []workflows.Violation

	for _, violation := range workflows.Check(file, content, workflows.AllowedActions(governance)) {
		if violation.Rule == workflows.RuleRunner {
			found = append(found, violation)
		}
	}

	return found
}
