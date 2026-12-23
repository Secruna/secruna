// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const (
	releaseTrigger = "  push:\n    tags: [\"v*\"]\n"
	hostedRunner   = "    runs-on: ubuntu-24.04\n"
)

// Rule W12: the environment release may be named
// in release.yml, which may start on a tag push and on workflow_dispatch;
// other environments may be named anywhere.
func TestEnvironmentRuleAcceptsTheTagWorkflow(t *testing.T) {
	t.Parallel()

	withEnvironment := strings.Replace(goodRelease, hostedRunner, hostedRunner+"    environment: release\n", 1)

	for name, tc := range map[string]struct{ file, content string }{
		"release environment in release.yml": {"release.yml", withEnvironment},
		"quoted name in release.yml":         {"release.yml", strings.Replace(withEnvironment, "environment: release", `environment: "release"`, 1)},
		"tag push and workflow_dispatch":     {"release.yml", strings.Replace(dispatchRelease(t), hostedRunner, hostedRunner+"    environment: release\n", 1)},
		"tags as a block list":               {"release.yml", strings.Replace(withEnvironment, releaseTrigger, "  push:\n    tags:\n      - \"v*\" # releases\n", 1)},
		"another environment in ci.yml":      {"ci.yml", strings.Replace(goodWorkflow, hostedRunner, hostedRunner+"    environment: names\n", 1)},
		"variable of that name in ci.yml":    {"ci.yml", strings.Replace(goodWorkflow, hostedRunner, hostedRunner+"    env:\n      environment: release\n", 1)},
		"action input of that name":          {"ci.yml", goodWorkflow + "      - uses: ./integrations/scan-action\n        with:\n          environment: release\n"},
		"one-line command with the text":     {"ci.yml", goodWorkflow + "      - run: 'echo environment: release'\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := workflows.Check(tc.file, tc.content, workflows.AllowedActions(governance)); len(got) != 0 {
				t.Fatalf("violations = %v, want none", got)
			}
		})
	}
}

// Each case is a negative control of rule W12: a workflow with one defect.
// Where rule W4 reports the same trigger too, W12 must still be among the
// rules.
func TestEnvironmentRuleReportsEachDefect(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ file, content, old, replacement string }{
		"release environment in ci.yml":      {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: release\n"},
		"in another workflow":                {"security.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: release\n"},
		"quoted":                             {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: 'release'\n"},
		"other letter case":                  {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: Release # same environment\n"},
		"mapping form":                       {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment:\n      name: release\n"},
		"flow mapping":                       {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: { name: release }\n"},
		"name from an expression":            {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: ${{ vars.TARGET }}\n"},
		"name on the next line":              {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment:\n      release\n"},
		"key with an escape":                 {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    \"environ\\u006dent\": release\n"},
		"key and value on two lines":         {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    ? environment\n    : release\n"},
		"given twice":                        {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    environment: names\n    environment: release\n"},
		"job in flow form":                   {"ci.yml", goodWorkflow, "\njobs:\n", "\njobs:\n  flow: { runs-on: ubuntu-24.04, environment: release }\n"},
		"in a second document":               {"ci.yml", goodWorkflow, "name: ci\n", "name: first\n---\nname: ci\njobs:\n  a:\n    environment: release\n---\n"},
		"invalid YAML":                       {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    name: a: b\n"},
		"release.yml on pull_request":        {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "  pull_request:\n"},
		"release.yml on pull_request_target": {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "  pull_request_target:\n"},
		"release.yml on workflow_run":        {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "  workflow_run:\n    workflows: [ci]\n"},
		"release.yml on schedule":            {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "  schedule:\n    - cron: \"1 2 * * *\"\n"},
		"release.yml on workflow_call":       {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "  workflow_call:\n"},
		"release.yml on a branch push":       {"release.yml", goodRelease, releaseTrigger, "  push:\n    branches: [main]\n"},
		"release.yml on tags and branches":   {"release.yml", goodRelease, releaseTrigger, releaseTrigger + "    branches: [main]\n"},
		"release.yml on any push":            {"release.yml", goodRelease, releaseTrigger, "  push:\n"},
		"release.yml triggers as a scalar":   {"release.yml", goodRelease, "on:\n" + releaseTrigger, "on: push\n"},
		"release.yml triggers as a list":     {"release.yml", goodRelease, "on:\n" + releaseTrigger, "on: [push, pull_request]\n"},
		"release.yml triggers indented by 4": {"release.yml", goodRelease, releaseTrigger, "    pull_request:\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(tc.content, tc.old) {
				t.Fatalf("the workflow does not contain %q", tc.old)
			}

			broken := strings.Replace(tc.content, tc.old, tc.replacement, 1)
			if got := rulesOf(workflows.Check(tc.file, broken, workflows.AllowedActions(governance))); !slices.Contains(got, workflows.RuleEnvironment) {
				t.Fatalf("rules = %q, want %q among them", got, workflows.RuleEnvironment)
			}
		})
	}
}

// Rule W12 on the repository's own files: release.yml names
// the environment release and passes; the same line in the job
// release-snapshot of ci.yml, and a pull_request trigger in release.yml, fail
// rule W12.
func TestRepositoryNamesTheReleaseEnvironmentOnlyInTheTagWorkflow(t *testing.T) {
	t.Parallel()

	allowed := workflows.AllowedActions(readRepositoryFile(t, workflows.PolicyFile))
	release := readRepositoryFile(t, ".github/workflows/release.yml")
	ci := readRepositoryFile(t, ".github/workflows/ci.yml")

	if !strings.Contains(release, "\n    environment: release\n") {
		t.Fatalf("release.yml does not name the environment release: the test would prove nothing")
	}

	if got := workflows.Check("release.yml", release, allowed); len(got) != 0 {
		t.Fatalf("release.yml: violations = %v, want none", got)
	}

	job := "\n  release-snapshot:\n    name: release-snapshot (${{ matrix.arch }})\n"
	if !strings.Contains(ci, job) || !strings.Contains(release, "\non:\n"+releaseTrigger) {
		t.Fatalf("ci.yml has no job release-snapshot, or release.yml does not start on a tag push only")
	}

	for name, tc := range map[string]struct{ file, content string }{
		"release environment in release-snapshot": {"ci.yml", strings.Replace(ci, job, job+"    environment: release\n", 1)},
		"pull_request trigger in release.yml":     {"release.yml", strings.Replace(release, releaseTrigger, releaseTrigger+"  pull_request:\n", 1)},
	} {
		if got := rulesOf(workflows.Check(tc.file, tc.content, allowed)); !slices.Contains(got, workflows.RuleEnvironment) {
			t.Errorf("%s: rules = %q, want %q among them", name, got, workflows.RuleEnvironment)
		}
	}
}

// releaseSecrets are the secrets without which a tagged release must not
// start.
func releaseSecrets() []string {
	return []string{"MACOS_SIGN_P12", "MACOS_SIGN_PASSWORD", "MACOS_NOTARY_ISSUER_ID", "MACOS_NOTARY_KEY_ID", "MACOS_NOTARY_KEY", "HOMEBREW_TAP_TOKEN"}
}

// uncheckedSecrets returns the release secrets that the first run: step of
// the job release does not refuse when they are empty: the step must take
// each from the secrets context, test each for emptiness and exit non-zero,
// before the checkout.
func uncheckedSecrets(workflow string) []string {
	_, job, _ := strings.Cut(workflow, "\n  release:\n")
	job, _, _ = strings.Cut(job, "\n  npm-publish:\n")
	step, _, found := strings.Cut(job, "actions/checkout@")

	if !found || !strings.Contains(step, `if [ -z "$(printenv "$name")" ]; then`) || !strings.Contains(step, `exit "$missing"`) {
		return releaseSecrets()
	}

	var unchecked []string

	for _, name := range releaseSecrets() {
		_, loop, _ := strings.Cut(step, "for name in ")
		loop, _, _ = strings.Cut(loop, "; do")

		if !strings.Contains(step, name+": ${{ secrets."+name+" }}\n") || !slices.Contains(strings.Fields(loop), name) {
			unchecked = append(unchecked, name)
		}
	}

	return unchecked
}

// The job release refuses to start without the
// notarisation secrets or the tap token. The step is read, not run; taking
// one name out of it is detected.
func TestReleaseJobRefusesToStartWithoutItsSecrets(t *testing.T) {
	t.Parallel()

	release := readRepositoryFile(t, signingTree+"/"+signingFile)
	if got := uncheckedSecrets(release); len(got) != 0 {
		t.Fatalf("the job release of release.yml starts without checking %q", got)
	}

	for _, name := range releaseSecrets() {
		broken := strings.Replace(release, " "+name+" ", " ", 1)
		if name == "HOMEBREW_TAP_TOKEN" {
			broken = strings.Replace(release, " "+name+"; do", "; do", 1)
		}

		if got := uncheckedSecrets(broken); !slices.Equal(got, []string{name}) {
			t.Errorf("without %s in the loop: unchecked = %q, want [%q]", name, got, name)
		}
	}
}

// The step that TestReleaseJobRefusesToStartWithoutItsSecrets reads, run: it
// succeeds with every secret set, and with one absent or empty it fails and
// names that one only.
func TestReleaseJobStopsOnAnAbsentOrEmptySecret(t *testing.T) {
	t.Parallel()

	script := ""

	for _, step := range releaseModeWorkflow(t).Jobs["release"].Steps {
		if step.Name == "Refuse a release without the notarisation secrets or the tap token" {
			script = step.Run
		}
	}

	if script == "" {
		t.Fatal("the job release has no step that refuses absent secrets")
	}

	run := func(environment []string) (string, error) {
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, environment...)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	var all []string
	for _, name := range releaseSecrets() {
		all = append(all, name+"={{secret:fixture:1}}")
	}

	if out, err := run(all); err != nil || out != "" {
		t.Fatalf("every secret set: err = %v, output = %q, want success and no output", err, out)
	}

	for index, name := range releaseSecrets() {
		others := slices.Delete(slices.Clone(all), index, index+1)

		for state, environment := range map[string][]string{"absent": others, "empty": append(slices.Clone(others), name+"=")} {
			out, err := run(environment)
			if err == nil || strings.Count(out, "::error::") != 1 || !strings.Contains(out, "the secret "+name+" ") {
				t.Errorf("%s %s: err = %v, output = %q, want a failure that names it only", name, state, err, out)
			}
		}
	}
}

func readRepositoryFile(t *testing.T, rel string) string {
	t.Helper()

	content, err := os.ReadFile("../../../" + rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}

	return string(content)
}
