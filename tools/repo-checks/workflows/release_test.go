// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// goodRelease is the shape that rule W11 requires of release.yml: a
// call of platforms.yml that every publishing job needs, the
// verification of signature and checksums before the release is created,
// and the release created as a draft.
const goodRelease = `name: release
on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  tag:
    name: tag
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: make check
  platforms:
    name: platforms
    uses: ./.github/workflows/platforms.yml
    permissions:
      contents: read
  release:
    name: release
    needs: [tag, platforms]
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - if: ${{ vars.RELEASE_MODE == 'public' }}
        run: bin/cosign sign-blob --yes --bundle checksums.txt.sigstore.json checksums.txt
      - name: Verify
        if: ${{ vars.RELEASE_MODE == 'public' }}
        run: |
          bin/cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt
          sha256sum --check --strict checksums.txt
      - name: Create
        run: gh release create "$TAG" --draft --verify-tag dist/*
  npm-publish:
    if: ${{ vars.RELEASE_MODE == 'public' }}
    name: npm-publish
    needs: [release, platforms]
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: npm publish --provenance dist/npm/cli
`

func TestReleaseRuleAcceptsTheDesignedWorkflow(t *testing.T) {
	t.Parallel()

	if got := workflows.Check("release.yml", goodRelease, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}

// Each case is a negative control of rule
// W11, the designed release workflow with one defect.
func TestReleaseRuleReportsEachDefect(t *testing.T) {
	t.Parallel()

	verify := "      - name: Verify\n        if: ${{ vars.RELEASE_MODE == 'public' }}\n        run: |\n          bin/cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt\n          sha256sum --check --strict checksums.txt\n"
	create := "      - name: Create\n        run: gh release create \"$TAG\" --draft --verify-tag dist/*\n"

	for name, tc := range map[string]struct{ old, replacement string }{
		"no platforms call":                   {"    uses: ./.github/workflows/platforms.yml\n", "    runs-on: ubuntu-24.04\n"},
		"release job without the call":        {"needs: [tag, platforms]", "needs: [tag]"},
		"npm job without needs":               {"    needs: [release, platforms]\n", ""},
		"publishing job with another name":    {"  npm-publish:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    name: npm-publish\n    needs: [release, platforms]\n", "  npm:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    name: npm\n    needs: [release]\n"},
		"needs as a block list":               {"needs: [tag, platforms]", "needs:\n      - tag\n      - platforms"},
		"publishing job that always runs":     {"    needs: [tag, platforms]\n", "    needs: [tag, platforms]\n    if: always()\n"},
		"release that is not a draft":         {" --draft --verify-tag", " --verify-tag"},
		"draft switched off":                  {" --draft --verify-tag", " --draft=false --verify-tag"},
		"verification after the create":       {verify + create, create + verify},
		"no checksum verification":            {"          sha256sum --check --strict checksums.txt\n", ""},
		"verification only in a comment":      {"          bin/cosign verify-blob", "          # bin/cosign verify-blob"},
		"no release created":                  {create, ""},
		"draft published by the workflow":     {create, create + "      - run: gh release edit \"$TAG\" --draft=false\n"},
		"no verification step":                {verify, ""},
		"signature step without verification": {"          bin/cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodRelease, tc.old) {
				t.Fatalf("the designed release workflow does not contain %q", tc.old)
			}

			broken := strings.Replace(goodRelease, tc.old, tc.replacement, 1)
			got := rulesOf(workflows.Check("release.yml", broken, workflows.AllowedActions(governance)))

			if len(got) == 0 || slices.ContainsFunc(got, func(rule string) bool { return rule != workflows.RuleRelease }) {
				t.Fatalf("rules = %q, want only %q", got, workflows.RuleRelease)
			}
		})
	}
}

// Rule W11 is about release.yml only; another workflow without a draft
// release or a platforms call is not a release workflow.
func TestReleaseRuleAppliesToReleaseYmlOnly(t *testing.T) {
	t.Parallel()

	if got := workflows.Check("ci.yml", goodWorkflow, workflows.AllowedActions(governance)); len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}
