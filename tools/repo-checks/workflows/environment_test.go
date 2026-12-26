// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"fmt"
	"maps"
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
	// A reusable workflow of another repository may name the environment
	// release, which resolves in the caller's repository.
	remoteCall = "  call:\n    uses: actions/checkout/.github/workflows/deploy.yml@" + sha + " # v7.0.1\n"
	localCall  = "  call:\n    uses: ./.github/workflows/platforms.yml\n"
	// The one remote call that is accepted outside release.yml, in the rehearsal only (rule W16).
	rehearsalCall = "  call:\n    uses: Secruna/secruna/.github/workflows/build-sign.yml@" + sha + " # signer\n"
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
		"local reusable workflow in ci.yml":  {"ci.yml", strings.Replace(goodWorkflow, "  test:\n", localCall+"  test:\n", 1)},
		"key-like text in a run: block": {"ci.yml", strings.Replace(goodWorkflow, "      - run: make check # gates\n",
			"      - run: |\n          printf '\"a\\n\": %s\\n' b\n          ? environment\n", 1)},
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
		"double-quoted key with an escape":   {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    \"environm\\u0065nt\": release\n"},
		"explicit key":                       {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    ? environment\n    : release\n"},
		"explicit key in a sequence":         {"ci.yml", goodWorkflow, hostedRunner, hostedRunner + "    - ? environment\n"},
		"remote reusable workflow":           {"ci.yml", goodWorkflow, "  test:\n", remoteCall + "  test:\n"},
		"remote call, quoted key":            {"ci.yml", goodWorkflow, "  test:\n", strings.Replace(remoteCall, "uses:", "\"uses\":", 1) + "  test:\n"},
		"remote call, space before colon":    {"ci.yml", goodWorkflow, "  test:\n", strings.Replace(remoteCall, "uses:", "uses :", 1) + "  test:\n"},
		"remote call, deeper indentation":    {"ci.yml", goodWorkflow, "  test:\n", strings.Replace(remoteCall, "    uses:", "      uses:", 1) + "  test:\n"},
		"rehearsal signer in ci.yml":         {"ci.yml", goodWorkflow, "  test:\n", rehearsalCall + "  test:\n"},
		"other remote call in the rehearsal": {workflows.RehearsalFile, goodWorkflow, "  test:\n", remoteCall + "  test:\n"},
		"rehearsal signer not at a commit":   {workflows.RehearsalFile, goodWorkflow, "  test:\n", strings.Replace(rehearsalCall, "@"+sha, "@main", 1) + "  test:\n"},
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

// Rule W12 in release.yml itself: a reusable workflow that it calls may name
// the environment release, and with secrets: inherit it reads every secret of
// it. Only the signing workflow is called from another repository, and no call
// inherits the secrets, in any notation.
func TestEnvironmentRuleConfinesTheCallsOfTheReleaseWorkflow(t *testing.T) {
	t.Parallel()

	const (
		signCall = "  sign:\n    uses: " + workflows.SigningWorkflow + "@" + sha + " # v1.0.1\n"
		named    = "    secrets:\n      HOMEBREW_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}\n"
		inherit  = "    secrets: inherit\n"
	)

	for name, tc := range map[string]struct {
		calls string
		ok    bool
	}{
		"signing workflow, named secrets":    {signCall + named, true},
		"local workflow":                     {localCall, true},
		"signing workflow, inherit":          {signCall + inherit, false},
		"local workflow, inherit":            {localCall + inherit, false},
		"quoted inherit":                     {signCall + "    secrets: \"inherit\"\n", false},
		"escaped inherit":                    {signCall + "    \"secre\\u0074s\": \"inheri\\u0074\"\n", false},
		"inherit in a flow mapping":          {"  sign: { uses: " + workflows.SigningWorkflow + "@" + sha + ", secrets: inherit }\n", false},
		"secrets given twice":                {signCall + named + inherit, false},
		"other repository":                   {remoteCall, false},
		"other repository, escaped key":      {strings.Replace(remoteCall, "uses:", "\"use\\u0073\":", 1), false},
		"other workflow of the signing tree": {strings.Replace(signCall, "build-sign.yml", "other.yml", 1), false},
		"signing workflow at a branch":       {strings.Replace(signCall, "@"+sha, "@main", 1), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			content := strings.Replace(goodRelease, "\njobs:\n", "\njobs:\n"+tc.calls, 1)
			got := rulesOf(workflows.Check("release.yml", content, workflows.AllowedActions(governance)))

			if slices.Contains(got, workflows.RuleEnvironment) == tc.ok {
				t.Fatalf("rules = %q, want %q among them = %v", got, workflows.RuleEnvironment, !tc.ok)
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

// The job release of the signing workflow refuses to start without the
// notarisation secrets or the tap token. Its step runs in every public release (its
// condition is exactly the public-mode one), before the checkout, takes each
// secret from the secrets context, and its script, run here as the runner
// runs it (bash -e), succeeds with every secret set and exits non-zero naming
// the secret when any one is empty or absent.
func TestReleaseJobRefusesToStartWithoutItsSecrets(t *testing.T) {
	t.Parallel()

	const refusal = "Refuse a release without the notarisation secrets or the tap token"

	script, at, checkout := "", -1, -1

	for i, step := range releaseModeWorkflow(t).Jobs["release"].Steps {
		if step.Name == refusal {
			script, at = step.Run, i

			if step.If != publicCondition {
				t.Errorf("%s: if = %q, want %q", refusal, step.If, publicCondition)
			}

			for _, name := range releaseSecrets() {
				if got, want := step.Env[name], "${{ secrets."+name+" }}"; got != want {
					t.Errorf("%s: env %s = %q, want %q", refusal, name, got, want)
				}
			}
		}

		if strings.HasPrefix(step.Uses, "actions/checkout@") && checkout < 0 {
			checkout = i
		}
	}

	if script == "" || checkout < 0 || at > checkout {
		t.Fatalf("the job release has no step %q before its checkout (step %d, checkout %d)", refusal, at, checkout)
	}

	all := make(map[string]string)
	for i, name := range releaseSecrets() {
		all[name] = fmt.Sprintf("{{secret:fixture:%d}}", i+1)
	}

	if out, err := runSecretsStep(t, script, all); err != nil {
		t.Fatalf("every secret set: err = %v, output %s", err, out)
	}

	for _, name := range releaseSecrets() {
		empty, absent := maps.Clone(all), maps.Clone(all)
		empty[name] = ""
		delete(absent, name)

		for state, env := range map[string]map[string]string{"empty": empty, "absent": absent} {
			if out, err := runSecretsStep(t, script, env); err == nil || !strings.Contains(out, "the secret "+name+" ") {
				t.Errorf("%s %s: err = %v, output %q; want a refusal that names it", name, state, err, out)
			}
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

func runSecretsStep(t *testing.T, script string, env map[string]string) (string, error) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}

	for _, name := range slices.Sorted(maps.Keys(env)) {
		cmd.Env = append(cmd.Env, name+"="+env[name])
	}

	out, err := cmd.CombinedOutput()

	return string(out), err
}

func readRepositoryFile(t *testing.T, rel string) string {
	t.Helper()

	content, err := os.ReadFile("../../../" + rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}

	return string(content)
}
