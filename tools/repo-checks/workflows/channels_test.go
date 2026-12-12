// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const (
	pushOnly      = "    if: github.event_name == 'push'\n"
	publicJobIf   = "    if: ${{ vars.RELEASE_MODE == 'public' }}\n"
	npmNeeds      = "    needs: [release, platforms]\n"
	channelTagEnv = "    env:\n      TAG: ${{ github.event_name == 'workflow_dispatch' && inputs.tag || github.ref_name }}\n"
	refusalStep   = `      - name: Refuse anything but a published vX.Y.Z release; a dispatch runs only on main
        env:
          EVENT: ${{ github.event_name }}
          REF: ${{ github.ref }}
        run: |
          if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "::error::not a release tag: $TAG"; exit 1; fi
          if [ "$EVENT" = workflow_dispatch ]; then test "$REF" = refs/heads/main; else test "$REF" = "refs/tags/$TAG"; fi
          test "$(gh release view "$TAG" --json isDraft --jq .isDraft)" = false
`
)

// dispatchRelease is goodRelease with the channels-only dispatch: the jobs
// before the channels run on a tag push only, and the channel job runs under
// its guard, reads TAG and refuses anything but a published release.
func dispatchRelease(t *testing.T) string {
	t.Helper()

	out := goodRelease

	for _, edit := range []struct{ old, replacement string }{
		{releaseTrigger, releaseTrigger + "  workflow_dispatch:\n    inputs:\n      tag:\n        required: true\n        type: string\n      channels:\n        required: true\n        type: string\n"},
		{"  tag:\n    name: tag\n", "  tag:\n" + pushOnly + "    name: tag\n"},
		{"  platforms:\n    name: platforms\n", "  platforms:\n" + pushOnly + "    name: platforms\n"},
		{"  release:\n    name: release\n", "  release:\n" + pushOnly + "    name: release\n"},
		{publicJobIf + "    name: npm-publish\n" + npmNeeds, "    if: " + workflows.ChannelGuard("npm-publish", []string{"release", "platforms"}) + "\n    name: npm-publish\n" + npmNeeds + channelTagEnv},
		{"      - run: npm publish", refusalStep + npmVerificationSteps + "      - run: npm publish"},
	} {
		if !strings.Contains(out, edit.old) {
			t.Fatalf("the designed release workflow does not contain %q", edit.old)
		}

		out = strings.Replace(out, edit.old, edit.replacement, 1)
	}

	return out
}

const npmVerificationSteps = `      - run: >-
          bin/cosign verify-blob --bundle "$RUNNER_TEMP/npm-release/checksums.txt.sigstore.json"
          --certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'
          --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "refs/tags/$TAG"
          --certificate-oidc-issuer https://token.actions.githubusercontent.com
          "$RUNNER_TEMP/npm-release/checksums.txt"
      - if: github.event_name == 'workflow_dispatch'
        working-directory: ${{ runner.temp }}/npm-release
        run: sha256sum --check --strict --ignore-missing checksums.txt
`

func TestDispatchReleaseIsAccepted(t *testing.T) {
	t.Parallel()

	if got := workflows.Check("release.yml", dispatchRelease(t), workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}

// The dispatch part of W12 belongs to the channels-only re-run beside a tag
// release. A release workflow that starts by hand only, with no tag push, is
// another design and is not checked for it; adding a tag push to the same
// workflow brings the check back.
func TestDispatchOnlyReleaseIsNotAChannelRerun(t *testing.T) {
	t.Parallel()

	const manual = "name: release\non:\n  workflow_dispatch:\n    inputs:\n      first:\n        type: string\npermissions: {}\njobs:\n" +
		"  release:\n    if: github.ref == 'refs/heads/main'\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo release\n"

	dispatchFindings := func(content string) []string {
		var out []string
		for _, v := range workflows.Check("release.yml", content, workflows.AllowedActions(governance)) {
			if v.Rule == workflows.RuleEnvironment && strings.Contains(v.Text, "with workflow_dispatch") {
				out = append(out, v.String())
			}
		}
		return out
	}

	if got := dispatchFindings(manual); len(got) != 0 {
		t.Fatalf("dispatch-only workflow: findings = %v, want none", got)
	}

	withTag := strings.Replace(manual, "on:\n", "on:\n"+releaseTrigger, 1)
	if got := dispatchFindings(withTag); len(got) == 0 {
		t.Fatal("tag push and dispatch: no finding for a job that also runs on the dispatch")
	}
}

// The guard runs a channel on a tag push only after every need succeeded, and
// on a dispatch only on main, when selected, with every need skipped.
func TestChannelGuardShape(t *testing.T) {
	t.Parallel()

	guard := workflows.ChannelGuard("ciwrappers", []string{"tag", "release"})
	for _, want := range []string{
		"vars.RELEASE_MODE == 'public'",
		"github.event_name == 'push' && needs.tag.result == 'success' && needs.release.result == 'success'",
		"github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && contains(format(',{0},', fromJSON(toJSON(inputs)).channels), ',ciwrappers,')",
		"needs.tag.result == 'skipped' && needs.release.result == 'skipped'",
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("guard %q lacks %q", guard, want)
		}
	}
}

// The same guard must lint with or without a dispatch trigger. Reading an
// undeclared top-level input is the negative control for the tag-only workflow.
func TestChannelGuardActionlint(t *testing.T) {
	t.Parallel()

	guard := workflows.ChannelGuard("npm-publish", []string{"build"})
	for _, tc := range []struct {
		name, trigger, guard, diagnostic string
	}{
		{name: "tag push", trigger: "  push:\n    tags: ['v*']\n", guard: guard},
		{name: "dispatch", trigger: "  workflow_dispatch:\n    inputs:\n      channels:\n        type: string\n        required: true\n", guard: guard},
		{
			name: "undeclared input", trigger: "  push:\n    tags: ['v*']\n",
			guard:      strings.ReplaceAll(guard, "fromJSON(toJSON(inputs)).channels", "inputs.channels"),
			diagnostic: `property "channels" is not defined in object type {}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			workflow := "name: channels\non:\n" + tc.trigger + `permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo build
  npm-publish:
    needs: [build]
    runs-on: ubuntu-latest
    if: ` + tc.guard + `
    steps:
      - run: echo channel
`
			cmd := exec.CommandContext(t.Context(), "../../../bin/actionlint", "-shellcheck=", "-pyflakes=", "-")
			cmd.Stdin = strings.NewReader(workflow)
			out, err := cmd.CombinedOutput()
			if tc.diagnostic == "" {
				if err != nil {
					t.Fatalf("actionlint: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), tc.diagnostic) {
				t.Fatalf("actionlint: %v\n%s\nwant rejection containing %q", err, out, tc.diagnostic)
			}
		})
	}
}

// Negative controls of the dispatch part of W12 (and of W11 and W13 where a
// weaker guard lets a publishing job run after a failed or skipped need).
func TestDispatchReleaseReportsEachDefect(t *testing.T) {
	t.Parallel()

	good := dispatchRelease(t)
	guard := workflows.ChannelGuard("npm-publish", []string{"release", "platforms"})

	for name, tc := range map[string]struct{ old, replacement, rule string }{
		"tag job also on dispatch":       {"  tag:\n" + pushOnly, "  tag:\n", workflows.RuleEnvironment},
		"platforms also on dispatch":     {"  platforms:\n" + pushOnly, "  platforms:\n", workflows.RuleEnvironment},
		"push-only condition weakened":   {"  tag:\n" + pushOnly, "  tag:\n    if: github.event_name == 'push' || true\n", workflows.RuleEnvironment},
		"needs that never skip":          {"  release:\n" + pushOnly, "  release:\n    if: ${{ !cancelled() }}\n", workflows.RuleEnvironment},
		"channel on always()":            {"    if: " + guard + "\n", "    if: ${{ always() && vars.RELEASE_MODE == 'public' }}\n", workflows.RuleEnvironment},
		"dispatch on any branch":         {guard, strings.Replace(guard, "github.ref == 'refs/heads/main' && ", "", 1), workflows.RuleRelease},
		"dispatch after a failed need":   {guard, strings.ReplaceAll(guard, "== 'skipped'", "!= 'success'"), workflows.RuleRelease},
		"push after a skipped need":      {guard, strings.Replace(guard, "needs.release.result == 'success'", "needs.release.result != 'failure'", 1), workflows.RuleRelease},
		"guard without public mode":      {guard, strings.Replace(guard, "vars.RELEASE_MODE == 'public' && ", "", 1), workflows.RuleRelease},
		"channel of another job":         {guard, workflows.ChannelGuard("ciwrappers", []string{"release", "platforms"}), workflows.RuleRelease},
		"tag from the ref only":          {channelTagEnv, "    env:\n      TAG: ${{ github.ref_name }}\n", workflows.RuleEnvironment},
		"no refusal step":                {refusalStep, "", workflows.RuleEnvironment},
		"refusal without the ref check":  {"          if [ \"$EVENT\" = workflow_dispatch ]; then test \"$REF\" = refs/heads/main; else test \"$REF\" = \"refs/tags/$TAG\"; fi\n", "", workflows.RuleEnvironment},
		"refusal without the draft test": {"          test \"$(gh release view \"$TAG\" --json isDraft --jq .isDraft)\" = false\n", "", workflows.RuleEnvironment},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(good, tc.old) {
				t.Fatalf("the dispatch workflow does not contain %q", tc.old)
			}

			broken := strings.Replace(good, tc.old, tc.replacement, 1)
			if got := rulesOf(workflows.Check("release.yml", broken, workflows.AllowedActions(governance))); !slices.Contains(got, tc.rule) {
				t.Fatalf("rules = %q, want %q among them", got, tc.rule)
			}
		})
	}
}
