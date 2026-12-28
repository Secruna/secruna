// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

const governance = `# governance
allowed_actions:
  - actions/checkout # first-party
  - actions/setup-go

other_key:
  - not/an-action
`

const goodWorkflow = `name: ci
on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  test:
    name: test
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    env:
      PR_TITLE: ${{ github.event.pull_request.title }}
    steps:
      - uses: actions/checkout@` + sha + ` # v7.0.1
        with:
          persist-credentials: false
      - name: Go
        uses: actions/setup-go@` + sha + ` # v7.0.0
      - uses: ./.github/actions/local
      - run: make check # gates
`

func rulesOf(violations []workflows.Violation) []string {
	rules := make([]string, 0, len(violations))
	for _, violation := range violations {
		rules = append(rules, violation.Rule)
	}

	return rules
}

func TestAllowedActionsReadsOnlyItsOwnKey(t *testing.T) {
	t.Parallel()

	got := workflows.AllowedActions(governance)
	if want := []string{"actions/checkout", "actions/setup-go"}; !slices.Equal(got, want) {
		t.Fatalf("AllowedActions = %q, want %q", got, want)
	}
}

func TestCheckAcceptsAHardenedWorkflow(t *testing.T) {
	t.Parallel()

	if got := workflows.Check("ci.yml", goodWorkflow, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}

	// The one inline zizmor ignore outside the fork design: a local action
	// that is the checked-out commit itself.
	local := strings.Replace(goodWorkflow, "- uses: ./.github/actions/local", "- uses: ./.github/actions/local # zizmor: ignore[self-repository] the commit under test", 1)
	if got := workflows.Check("ci.yml", local, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("self-repository on a local action: violations = %v, want none", got)
	}
}

// Each case is a negative control: the good workflow with exactly one defect.
func TestCheckReportsEachDefect(t *testing.T) {
	t.Parallel()

	pinnedCheckout := "uses: actions/checkout@" + sha + " # v7.0.1"

	for name, tc := range map[string]struct {
		old, replacement string
		want             string
	}{
		"no top-level permissions":     {"permissions: {}\n\njobs:", "jobs:", workflows.RulePermissions},
		"top-level write permissions":  {"permissions: {}\n\njobs:", "permissions: write-all\n\njobs:", workflows.RulePermissions},
		"action pinned by tag":         {pinnedCheckout, "uses: actions/checkout@v7", workflows.RulePinned},
		"action pinned by short hash":  {pinnedCheckout, "uses: actions/checkout@0123456 # v7.0.1", workflows.RulePinned},
		"pin without version comment":  {pinnedCheckout, "uses: actions/checkout@" + sha, workflows.RulePinned},
		"uses in flow style":           {"- uses: ./.github/actions/local", "- { uses: ./.github/actions/local }", workflows.RulePinned},
		"action not on the allow-list": {pinnedCheckout, "uses: someone/else@" + sha + " # v1.0.0", workflows.RuleAllowed},
		"pull_request_target":          {"  pull_request:", "  pull_request_target:", workflows.RuleTrigger},
		"workflow_run":                 {"  pull_request:", "  workflow_run:", workflows.RuleTrigger},
		"event text in run":            {"- run: make check # gates", "- run: echo \"${{ github.event.pull_request.title }}\"", workflows.RuleUntrusted},
		"head ref in run":              {"- run: make check # gates", "- run: git checkout ${{ github.head_ref }}", workflows.RuleUntrusted},
		"continue-on-error":            {"- run: make check # gates", "- run: make check\n        continue-on-error: true", workflows.RuleWeakened},
		"or true":                      {"- run: make check # gates", "- run: make check || true", workflows.RuleWeakened},
		"if false":                     {"- run: make check # gates", "- run: make check\n        if: false", workflows.RuleWeakened},
		"self-hosted runner":           {"runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]", workflows.RuleRunner},
		"label other than ephemeral":   {"runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux, x64, secruna-ephemeral, gpu]", workflows.RuleRunner},
		"ephemeral on macOS":           {"runs-on: ubuntu-24.04", "runs-on: [self-hosted, macos, secruna-ephemeral]", workflows.RuleRunner},
		"ephemeral with a container":   {"runs-on: ubuntu-24.04", ephemeral + "\n    container: golang:1", workflows.RuleRunner},
		"ephemeral with services":      {"runs-on: ubuntu-24.04", ephemeral + "\n    services:\n      db:\n        image: postgres", workflows.RuleRunner},
		"ephemeral in a signing job":   {"    name: test\n    runs-on: ubuntu-24.04", "    name: sign\n    " + ephemeral, workflows.RuleRunner},
		"self-hosted in a matrix":      {"runs-on: ubuntu-24.04", "runs-on: ${{ matrix.runner }}\n    strategy:\n      matrix:\n        runner: [self-hosted]", workflows.RuleRunner},
		"runner group":                 {"runs-on: ubuntu-24.04", "runs-on:\n      group: builders", workflows.RuleRunner},
		"secret with fork code":        {"PR_TITLE:", "DEPLOY: ${{ secrets.DEPLOY_KEY }}\n      PR_TITLE:", workflows.RuleForkCode},
		"secret by index":              {"PR_TITLE:", "DEPLOY: ${{ secrets['DEPLOY_KEY'] }}\n      PR_TITLE:", workflows.RuleForkCode},
		"secrets inherited":            {"    steps:", "    secrets: inherit\n    steps:", workflows.RuleForkCode},
		// Forms that once hid a secret or a runner from the rules.
		"whole secrets context":           {"PR_TITLE:", "ALL: ${{ toJSON(secrets) }}\n      PR_TITLE:", workflows.RuleForkCode},
		"secret behind a quoted hash":     {"- run: make check # gates", `- run: echo " #" ${{ secrets.DEPLOY_KEY }}`, workflows.RuleForkCode},
		"runner from an expression":       {"runs-on: ubuntu-24.04", `runs-on: ${{ fromJSON('["self-hosted","linux","x64","secruna-ephemeral"]') }}`, workflows.RuleRunner},
		"runner from a format expression": {"runs-on: ubuntu-24.04", "runs-on: [\"${{ format('{0}-hosted', 'self') }}\", linux]", workflows.RuleRunner},
		"self-hosted from an expression":  {"runs-on: ubuntu-24.04", `runs-on: ${{ fromJSON('["self-hosted","linux"]') }}`, workflows.RuleRunner},
		// An inline zizmor ignore switches part of gate G13 off.
		"zizmor ignore on a run step":       {"- run: make check # gates", "- run: make check # zizmor: ignore[template-injection]", workflows.RuleWeakened},
		"zizmor ignore on a pull_request":   {"  pull_request:", "  pull_request: # zizmor: ignore[dangerous-triggers]", workflows.RuleWeakened},
		"zizmor ignore of another rule":     {"- uses: ./.github/actions/local", "- uses: ./.github/actions/local # zizmor: ignore[unpinned-uses]", workflows.RuleWeakened},
		"zizmor ignore on a remote action":  {pinnedCheckout, pinnedCheckout + " zizmor: ignore[self-repository]", workflows.RuleWeakened},
		"zizmor ignore without a space":     {"- run: make check # gates", "- run: make check #zizmor:ignore[artipacked]", workflows.RuleWeakened},
		"zizmor ignore inside a block step": {"- run: make check # gates", "- run: |\n          make check # zizmor: ignore[artipacked]", workflows.RuleWeakened},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the good workflow does not contain %q", tc.old)
			}

			broken := strings.Replace(goodWorkflow, tc.old, tc.replacement, 1)

			got := rulesOf(workflows.Check("ci.yml", broken, workflows.AllowedActions(governance)))
			if !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("rules = %q, want exactly [%q]", got, tc.want)
			}
		})
	}
}

const ephemeral = "runs-on: [self-hosted, linux, x64, secruna-ephemeral]"

func TestCheckAcceptsTheEphemeralRunnerInAnOrdinaryJob(t *testing.T) {
	t.Parallel()

	workflow := strings.Replace(goodWorkflow, "runs-on: ubuntu-24.04", ephemeral, 1)
	if got := workflows.Check("ci.yml", workflow, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}

// goodPrivileged is the fork design of sdl.md §2.3: pull_request_target, a
// checkout of the base only, the change read as data through the API.
const goodPrivileged = `name: names
on:
  push:
    branches: [main]
  pull_request_target:

permissions: {}

jobs:
  pull-request:
    name: pull-request
    if: github.event_name == 'pull_request_target'
    runs-on: ubuntu-24.04
    environment: names
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@` + sha + ` # v7.0.1
        with:
          persist-credentials: false
      - name: Read the change through the API, as data
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
          SECRUNA_DENYLIST: ${{ secrets.SECRUNA_DENYLIST }}
        run: gh api "repos/x/y/pulls/$PR/files" > "$RUNNER_TEMP/files.json"
`

func TestCheckAcceptsTheForkDesignInTheThreeWorkflows(t *testing.T) {
	t.Parallel()

	// zizmor flags the trigger the design requires; the ignore of that one
	// finding is permitted on the trigger line of these three files only.
	ignored := strings.Replace(goodPrivileged, "  pull_request_target:", "  pull_request_target: # zizmor: ignore[dangerous-triggers]", 1)

	for _, file := range []string{"names.yml", "review.yml", "guard.yml"} {
		for _, workflow := range []string{goodPrivileged, ignored} {
			if got := workflows.Check(file, workflow, workflows.AllowedActions(governance)); len(got) != 0 {
				t.Errorf("%s: violations = %v, want none", file, got)
			}
		}
	}
}

// Each case is a negative control of rule W4: the fork design with one defect.
func TestCheckRefusesAPrivilegedTriggerThatReachesTheHead(t *testing.T) {
	t.Parallel()

	persist := "          persist-credentials: false"
	run := `        run: gh api "repos/x/y/pulls/$PR/files" > "$RUNNER_TEMP/files.json"`

	for name, tc := range map[string]struct {
		file, old, replacement string
		want                   []string
	}{
		"another workflow":       {"ci.yml", persist, persist, []string{workflows.RuleTrigger}},
		"checkout of the head":   {"names.yml", persist, persist + "\n          ref: ${{ github.event.pull_request.head.sha }}", []string{workflows.RuleTrigger, workflows.RuleUntrusted}},
		"checkout of a pull ref": {"names.yml", persist, persist + "\n          ref: refs/pull/1/merge", []string{workflows.RuleTrigger}},
		"checkout of the fork":   {"names.yml", persist, persist + "\n          repository: someone/fork", []string{workflows.RuleTrigger}},
		"git fetch of the head":  {"names.yml", run, "        run: git fetch origin pull/1/head && make check", []string{workflows.RuleTrigger}},
		"gh pr checkout":         {"review.yml", run, "        run: gh pr checkout 1", []string{workflows.RuleTrigger}},
		"head ref in env":        {"guard.yml", "GH_TOKEN:", "HEAD: ${{ github.head_ref }}\n          GH_TOKEN:", []string{workflows.RuleTrigger}},
		"workflow_run":           {"names.yml", "  pull_request_target:", "  workflow_run:", []string{workflows.RuleTrigger}},
		// Executing the change,
		// and the forms that hid a checkout from the rule.
		"runs a fetched file":        {"names.yml", run, `        run: bash "$RUNNER_TEMP/change/x.sh"`, []string{workflows.RuleTrigger}},
		"make in the change":         {"names.yml", run, `        run: make -C "$RUNNER_TEMP/change"`, []string{workflows.RuleTrigger}},
		"go run on the change":       {"guard.yml", run, `        run: go run "$RUNNER_TEMP/change"`, []string{workflows.RuleTrigger}},
		"program from a variable":    {"names.yml", run, "        run: |\n          X=\"$RUNNER_TEMP/change/x\"\n          \"$X\"", []string{workflows.RuleTrigger}},
		"unpacks a tarball":          {"names.yml", run, "        run: |\n          gh api repos/x/y/tarball/1 >t.tgz\n          tar -xzf t.tgz", []string{workflows.RuleTrigger}},
		"fetch behind a quoted hash": {"names.yml", run, `        run: echo " #" && git fetch origin refs/pull/1/head`, []string{workflows.RuleTrigger}},
		"fork in a flow mapping":     {"names.yml", "        with:\n" + persist, "        with: { persist-credentials: false, repository: someone/fork }", []string{workflows.RuleTrigger}},
		"reusable workflow call":     {"names.yml", "jobs:\n", "jobs:\n  call:\n    uses: ./.github/workflows/x.yml\n", []string{workflows.RuleTrigger}},
		"working directory":          {"names.yml", run, run + "\n        working-directory: ${{ runner.temp }}/change", []string{workflows.RuleTrigger}},
		"own shell":                  {"names.yml", run, run + "\n        shell: python {0}", []string{workflows.RuleTrigger}},
		"writes GITHUB_PATH":         {"names.yml", run, `        run: echo "$RUNNER_TEMP/change" >>"$GITHUB_PATH"`, []string{workflows.RuleTrigger}},
		"prints the secret":          {"names.yml", run, `        run: echo "$SECRUNA_DENYLIST"`, []string{workflows.RuleTrigger}},
		"traces the shell":           {"names.yml", run, "        run: set -x", []string{workflows.RuleTrigger}},
		"backticks":                  {"names.yml", run, "        run: echo `id`", []string{workflows.RuleTrigger}},
		// Data of the change written over what a later command executes, and the
		// variables that make a listed command execute it.
		"overwrites the Makefile":     {"names.yml", run, "        run: |\n          gh api repos/x/y/contents/z >Makefile\n          make repo-checks", []string{workflows.RuleTrigger}},
		"overwrites the check":        {"names.yml", run, `        run: gh api repos/x/y/contents/z >"$GITHUB_WORKSPACE/.cache/bin/repo-checks"`, []string{workflows.RuleTrigger}},
		"appends to a script":         {"names.yml", run, "        run: cat \"$RUNNER_TEMP/change/x\" >>tools/go", []string{workflows.RuleTrigger}},
		"writes with a clobber":       {"names.yml", run, "        run: echo x >|Makefile", []string{workflows.RuleTrigger}},
		"writes out of the directory": {"names.yml", run, `        run: echo x >"$RUNNER_TEMP/../y/Makefile"`, []string{workflows.RuleTrigger}},
		"writes inside $( )":          {"names.yml", run, "        run: X=$(echo x >Makefile)", []string{workflows.RuleTrigger}},
		"moves the directory":         {"names.yml", run, `        run: TREE="$GITHUB_WORKSPACE"; echo x >"$TREE/Makefile"`, []string{workflows.RuleTrigger}},
		"moves it in env":             {"names.yml", "GH_TOKEN:", "TREE: /home\n          GH_TOKEN:", []string{workflows.RuleTrigger}},
		"makefile from a variable":    {"names.yml", run, `        run: MAKEFILES="$RUNNER_TEMP/change/x.mk" make repo-checks`, []string{workflows.RuleTrigger}},
		"go flags in env":             {"names.yml", "GH_TOKEN:", "GOFLAGS: -toolexec=x\n          GH_TOKEN:", []string{workflows.RuleTrigger}},
		"sed script of the change":    {"names.yml", run, `        run: sed -n 1p -f "$RUNNER_TEMP/change/x"`, []string{workflows.RuleTrigger}},
		"ignore beside the trigger":   {"names.yml", "  pull_request_target:", "  pull_request_target: # zizmor: ignore[dangerous-triggers,excessive-permissions]", []string{workflows.RuleWeakened}},
		"ignore in another workflow":  {"ci.yml", "  pull_request_target:", "  pull_request_target: # zizmor: ignore[dangerous-triggers]", []string{workflows.RuleTrigger, workflows.RuleWeakened}},
		"ignore off the trigger":      {"names.yml", "    environment: names", "    environment: names # zizmor: ignore[dangerous-triggers]", []string{workflows.RuleWeakened}},
		"trigger behind an alias":     {"ci.yml", "name: names\non:\n  push:\n    branches: [main]\n  pull_request_target:\n", "name: &t pull_request_target\non: [push, *t]\n", []string{workflows.RuleAnchor, workflows.RuleAnchor}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodPrivileged, tc.old) {
				t.Fatalf("the fork design does not contain %q", tc.old)
			}

			broken := strings.Replace(goodPrivileged, tc.old, tc.replacement, 1)

			got := rulesOf(workflows.Check(tc.file, broken, workflows.AllowedActions(governance)))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("rules = %q, want exactly %q", got, tc.want)
			}
		})
	}
}

// Each fixture under testdata fails the
// whole check (Main), and the output names the file and the rule.
func TestFixturesFailTheCheckNamingTheRule(t *testing.T) {
	t.Parallel()

	for fixture, tc := range map[string]struct{ file, rule string }{
		"unpinned.yml":          {"ci.yml", workflows.RulePinned},
		"write-permissions.yml": {"ci.yml", workflows.RulePermissions},
		"target-head.yml":       {"names.yml", workflows.RuleTrigger},
		"self-hosted.yml":       {"ci.yml", workflows.RuleRunner},
		"ephemeral-release.yml": {"release.yml", workflows.RuleRunner},
		"secret-fork-code.yml":  {"ci.yml", workflows.RuleForkCode},
		// Rule W11.
		"release-without-platforms.yml": {"release.yml", workflows.RuleRelease},
		// Rule W12.
		"release-environment-pull-request.yml": {"ci.yml", workflows.RuleEnvironment},
		"release-on-pull-request.yml":          {"release.yml", workflows.RuleEnvironment},
	} {
		t.Run(fixture, func(t *testing.T) {
			t.Parallel()

			content, err := os.ReadFile(filepath.Join("testdata", fixture))
			if err != nil {
				t.Fatalf("read the fixture: %v", err)
			}

			root := t.TempDir()
			writeFile(t, root, filepath.FromSlash(workflows.PolicyFile), governance)
			writeFile(t, root, filepath.Join(".github", "workflows", tc.file), string(content))

			var stdout, stderr bytes.Buffer

			code := workflows.Main(context.Background(), []string{"-root", root}, &stdout, &stderr)
			if code != kit.ExitViolation {
				t.Fatalf("exit code = %d, want %d; stdout:\n%s\nstderr:\n%s", code, kit.ExitViolation, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String(), ".github/workflows/"+tc.file) || !strings.Contains(stdout.String(), ": "+tc.rule+": ") {
				t.Fatalf("stdout does not name the file and the rule %q:\n%s", tc.rule, stdout.String())
			}
		})
	}
}

// The repository's own workflows pass, and names.yml carries the fork design:
// it triggers on pull_request_target (never on pull_request), and a head
// checkout added to its pull-request job fails rule W4.
func TestRepositoryWorkflowsPassAndNamesUsesTheForkDesign(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := workflows.Main(context.Background(), []string{"-root", "../../.."}, &stdout, &stderr); code != kit.ExitClean {
		t.Fatalf("exit code = %d, want %d:\n%s%s", code, kit.ExitClean, stdout.String(), stderr.String())
	}

	names, err := os.ReadFile("../../../.github/workflows/names.yml")
	if err != nil {
		t.Fatalf("read names.yml: %v", err)
	}

	governanceFile, err := os.ReadFile("../../../" + workflows.PolicyFile)
	if err != nil {
		t.Fatalf("read %s: %v", workflows.PolicyFile, err)
	}

	on, _, _ := strings.Cut(string(names), "\npermissions:")
	if !strings.Contains(on, "\n  pull_request_target:") || strings.Contains(on, "\n  pull_request:") {
		t.Fatalf("names.yml must trigger on pull_request_target and not on pull_request:\n%s", on)
	}

	before, job, found := strings.Cut(string(names), "\n  pull-request:\n")
	persist := "\n          persist-credentials: false\n"

	if !found || !strings.Contains(job, persist) {
		t.Fatalf("names.yml has no job pull-request with a checkout of the base")
	}

	head := before + "\n  pull-request:\n" + strings.Replace(job, persist, persist+"          ref: refs/pull/1/head\n", 1)

	got := rulesOf(workflows.Check("names.yml", head, workflows.AllowedActions(string(governanceFile))))
	if !slices.Equal(got, []string{workflows.RuleTrigger}) {
		t.Fatalf("a head checkout in the pull-request job: rules = %q, want exactly [%q]", got, workflows.RuleTrigger)
	}

	// The fork design also requires "never executes" and "never prints a
	// list entry": running the change or printing the
	// variable that holds the list fails the check too.
	check := "\n          \"$GITHUB_WORKSPACE/.cache/bin/repo-checks\" names -text"
	for name, added := range map[string]string{
		"runs the change":  `bash "$TREE/x.sh"`,
		"makes the change": `make -C "$RUNNER_TEMP/change"`,
		"prints the list":  `echo "$SECRUNA_DENYLIST"`,
	} {
		if !strings.Contains(job, check) {
			t.Fatalf("names.yml: the pull-request job does not run %q", check)
		}

		broken := before + "\n  pull-request:\n" + strings.Replace(job, check, "\n          "+added+check, 1)
		if got := rulesOf(workflows.Check("names.yml", broken, workflows.AllowedActions(string(governanceFile)))); !slices.Equal(got, []string{workflows.RuleTrigger}) {
			t.Errorf("%s: rules = %q, want exactly [%q]", name, got, workflows.RuleTrigger)
		}
	}
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open the root: %v", err)
	}

	defer func() { _ = root.Close() }()

	if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := root.WriteFile(rel, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// The rules read jobs line by line, so a workflow whose jobs are written in a
// form those lines do not show is refused, and so is a runner or a secret that
// only a YAML parser sees. Each case is the good workflow with one defect.
func TestCheckRefusesFormsTheLineRulesCannotRead(t *testing.T) {
	t.Parallel()

	const (
		jobs   = "jobs:\n  test:\n    name: test\n    runs-on: ubuntu-24.04\n"
		runsOn = "    runs-on: ubuntu-24.04"
		title  = "      PR_TITLE: ${{ github.event.pull_request.title }}"
	)

	for name, tc := range map[string]struct {
		old, replacement string
		want             string
	}{
		"job in flow style":         {jobs, "jobs:\n  other: { runs-on: \"${{ vars.ANY_RUNNER }}\", steps: [] }\n  test:\n    name: test\n    runs-on: ubuntu-24.04\n", workflows.RuleRunner},
		"quoted job key":            {"  test:\n", "  \"test\":\n", workflows.RuleRunner},
		"quoted jobs key":           {"jobs:\n", "\"jobs\":\n", workflows.RuleRunner},
		"quoted runs-on":            {runsOn, "    \"runs-on\": ${{ vars.ANY_RUNNER }}", workflows.RuleRunner},
		"space before the colon":    {runsOn, "    runs-on : ${{ vars.ANY_RUNNER }}", workflows.RuleRunner},
		"runner list on two lines":  {runsOn, "    runs-on: [self-hosted,\n      linux]", workflows.RuleRunner},
		"runner group in flow":      {runsOn, "    runs-on: { group: builders }", workflows.RuleRunner},
		"tagged label":              {runsOn, "    runs-on: !!str self-hosted", workflows.RuleRunner},
		"escaped label":             {runsOn, `    runs-on: "self\x2dhosted"`, workflows.RuleRunner},
		"secret over two lines":     {title, title + "\n      KEY: ${{\n        secrets.DEPLOY_KEY }}", workflows.RuleForkCode},
		"secret in a folded block":  {title, title + "\n      KEY: >-\n        ${{\n        secrets.DEPLOY_KEY\n        }}", workflows.RuleForkCode},
		"escaped secret expression": {title, title + "\n      KEY: \"\\x24{{ secrets.DEPLOY_KEY }}\"", workflows.RuleForkCode},
		"quoted secrets inherit":    {"    steps:", "    secrets: \"inherit\"\n    steps:", workflows.RuleForkCode},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the good workflow does not contain %q", tc.old)
			}

			refusedOnlyBy(t, strings.Replace(goodWorkflow, tc.old, tc.replacement, 1), tc.want)
		})
	}

	// Jobs indented by four spaces: valid YAML that the line rules see as no job at all.
	refusedOnlyBy(t, "on: push\npermissions: {}\njobs:\n    test:\n        runs-on: ${{ vars.ANY_RUNNER }}\n        steps:\n            - run: make check\n", workflows.RuleRunner)

	// Not YAML at all: every rule that reads the decoded workflow refuses it by itself.
	broken := strings.Replace(goodWorkflow, runsOn, runsOn+"\n   broken: [", 1)
	if broken == goodWorkflow {
		t.Fatalf("the good workflow does not contain %q", runsOn)
	}

	got := rulesOf(workflows.Check("ci.yml", broken, workflows.AllowedActions(governance)))
	slices.Sort(got)

	if want := []string{workflows.RuleEnvironment, workflows.RulePrivate, workflows.RuleRunner}; !slices.Equal(got, want) {
		t.Errorf("not YAML: rules = %q, want exactly %q", got, want)
	}
}

// refusedOnlyBy fails unless the workflow has violations, all of one rule.
func refusedOnlyBy(t *testing.T, workflow, rule string) {
	t.Helper()

	got := rulesOf(workflows.Check("ci.yml", workflow, workflows.AllowedActions(governance)))
	if len(got) == 0 || slices.ContainsFunc(got, func(found string) bool { return found != rule }) {
		t.Errorf("rules = %q, want %q at least once and no other, for:\n%s", got, rule, workflow)
	}
}

// GITHUB_TOKEN stays permitted in every form, and a comment is not a value.
func TestCheckAcceptsTheJobTokenAndComments(t *testing.T) {
	t.Parallel()

	workflow := strings.Replace(goodWorkflow, "    steps:\n", "      TOKEN: >-\n        ${{\n        secrets.GITHUB_TOKEN\n        }}\n    # KEY: ${{\n    #   secrets.DEPLOY_KEY }}\n    steps:\n", 1)
	if got := workflows.Check("ci.yml", workflow, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}

func TestCommentedOutLinesAreIgnored(t *testing.T) {
	t.Parallel()

	commented := strings.Replace(goodWorkflow, "- run: make check # gates", "# - uses: actions/checkout@v7\n      # pull_request_target\n      - run: make check", 1)

	if got := workflows.Check("ci.yml", commented, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}
