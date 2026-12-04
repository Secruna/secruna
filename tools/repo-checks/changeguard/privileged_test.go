// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changeguard_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/changeguard"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// forkDesign is the design of sdl.md §2.3 for a pull_request_target
// workflow: a checkout of the base only, the change read through the API as
// data, a program built from the base.
const forkDesign = `name: review
on:
  pull_request_target:
    types: [opened, synchronize, reopened]

permissions: {}

jobs:
  agent:
    name: agent
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      pull-requests: read
    steps:
      - name: Check out the base branch (never the change)
        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v7.0.1
        with:
          persist-credentials: false
      - name: Build from the base
        run: go build -o .cache/bin/reviewer ./tools/reviewer
      - name: Review
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
        run: |
          gh api "repos/x/y/pulls/$PR/files" > "$RUNNER_TEMP/files.json"
          .cache/bin/reviewer --pr "$PR" > "$RUNNER_TEMP/verdict.json"
`

// Negative controls of the rule "no step executes pull-request content": the
// fork design with one step that runs, sources
// or makes executable what it fetched, or that takes text of the event other
// than the pull-request number.
func TestPrivilegedWorkflowExecutesNothingOfTheChange(t *testing.T) {
	t.Parallel()

	if got := changeguard.CheckPrivileged("review.yml", forkDesign); len(got) != 0 {
		t.Fatalf("the fork design: violations = %q, want none", got)
	}

	const (
		fetch = `          gh api "repos/x/y/pulls/$PR/files" > "$RUNNER_TEMP/files.json"`
		pr    = "          PR: ${{ github.event.pull_request.number }}"
	)

	for name, tc := range map[string]struct{ old, replacement string }{
		"run a fetched file":       {fetch, fetch + "\n          bash \"$RUNNER_TEMP/change/build.sh\""},
		"run a fetched executable": {fetch, fetch + "\n          \"$RUNNER_TEMP/change/tool\" --check"},
		"chained fetched file":     {fetch, fetch + " && \"$RUNNER_TEMP/files.json\""},
		"go run of fetched code":   {fetch, fetch + "\n          go run \"$RUNNER_TEMP/change/cmd\""},
		"make in fetched code":     {fetch, fetch + "\n          make -C \"$RUNNER_TEMP/change\""},
		"pipe to a shell":          {fetch, `          gh api "repos/x/y/contents/x.sh" | sh`},
		"eval":                     {fetch, `          eval "$(gh api repos/x/y/pulls/$PR --jq .body)"`},
		"source":                   {fetch, `          source "$RUNNER_TEMP/files.json"`},
		"dot":                      {fetch, `          . "$RUNNER_TEMP/files.json"`},
		"made executable":          {fetch, fetch + "\n          chmod +x \"$RUNNER_TEMP/files.json\""},
		"one-line run":             {"        run: go build", "        run: bash $RUNNER_TEMP/x.sh\n      - run: go build"},
		"title in env":             {pr, pr + "\n          TITLE: ${{ github.event.pull_request.title }}"},
		"body in env":              {pr, pr + "\n          BODY: ${{ github.event.pull_request.body }}"},
		"labels in env":            {pr, pr + "\n          LABELS: ${{ toJSON(github.event.pull_request.labels.*.name) }}"},
		"head sha in env":          {pr, pr + "\n          SHA: ${{ github.event.pull_request.head.sha }}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(forkDesign, tc.old) {
				t.Fatalf("the fork design does not contain %q", tc.old)
			}

			broken := strings.Replace(forkDesign, tc.old, tc.replacement, 1)
			if got := changeguard.CheckPrivileged("review.yml", broken); len(got) != 1 {
				t.Fatalf("violations = %q, want exactly one", got)
			}
		})
	}
}

// A workflow without pull_request_target is not this rule's business.
func TestOrdinaryWorkflowIsNotPrivileged(t *testing.T) {
	t.Parallel()

	ordinary := strings.Replace(forkDesign, "pull_request_target:", "pull_request:", 1) + "          bash \"$RUNNER_TEMP/x.sh\"\n"
	if got := changeguard.CheckPrivileged("ci.yml", ordinary); len(got) != 0 {
		t.Fatalf("violations = %q, want none", got)
	}
}

// The repository's guard.yml and names.yml exist, trigger on
// pull_request_target and not on pull_request, execute nothing of the change,
// hold no repository write permission and check out the base without
// persisted credentials.
func TestRepositoryPrivilegedWorkflowsReadTheChangeAsData(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := changeguard.WorkflowsMain(context.Background(), []string{"-root", repoRoot}, &stdout, &stderr); code != kit.ExitClean {
		t.Fatalf("exit %d, want 0:\n%s%s", code, stdout.String(), stderr.String())
	}

	for _, file := range []string{"guard.yml", "names.yml"} {
		content, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}

		text := string(content)

		on, _, _ := strings.Cut(text, "\npermissions:")
		if !strings.Contains(on, "\n  pull_request_target:") || strings.Contains(on, "\n  pull_request:") {
			t.Errorf("%s must trigger on pull_request_target and not on pull_request:\n%s", file, on)
		}

		for _, forbidden := range []string{"contents: write", "write-all", "actions: write", "checks: write", "statuses: write", "issues: write"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s holds %q; the workflow needs no repository write permission", file, forbidden)
			}
		}

		if !strings.Contains(text, "\n          persist-credentials: false\n") {
			t.Errorf("%s has no checkout of the base with persist-credentials: false", file)
		}
	}
}

// The check fails closed: a missing guard.yml or names.yml, or a missing
// workflow directory, is not a pass.
func TestWorkflowsMainFailsClosed(t *testing.T) {
	t.Parallel()

	for name, files := range map[string][]string{
		"no workflows": nil,
		"no guard.yml": {"names.yml"},
		"no names.yml": {"guard.yml"},
	} {
		root := t.TempDir()
		dir := filepath.Join(root, ".github", "workflows")

		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}

		for _, file := range files {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(forkDesign), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		var stdout, stderr bytes.Buffer

		if code := changeguard.WorkflowsMain(context.Background(), []string{"-root", root}, &stdout, &stderr); code != kit.ExitCannotRun {
			t.Errorf("%s: exit %d, want %d", name, code, kit.ExitCannotRun)
		}
	}
}
