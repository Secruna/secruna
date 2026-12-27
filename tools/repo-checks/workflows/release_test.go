// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// goodRelease is the shape that rule W11 requires of release.yml: a tag
// check and a call of platforms.yml that every publishing job needs, the
// verification of signature and checksums before the release is created,
// in a form that stops the job when it fails, and the release created as a
// draft.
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
      - run: bin/repo-checks tag-verify -tag "$GITHUB_REF_NAME" -commit "$GITHUB_SHA" -signers allowed_signers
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
        run: gh release create "$TAG" --draft --verify-tag dist/*.tar.gz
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
	create := "      - name: Create\n        run: gh release create \"$TAG\" --draft --verify-tag dist/*.tar.gz\n"
	blob := "          bin/cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt"
	sum := "          sha256sum --check --strict checksums.txt"

	for name, tc := range map[string]struct{ old, replacement string }{
		"no tag check":                           {"bin/repo-checks tag-verify", "bin/repo-checks workflows"},
		"release job without the tag check":      {"needs: [tag, platforms]", "needs: [platforms]"},
		"verification that falls back":           {blob + "\n", blob + " || echo unverified\n"},
		"verification that falls back to :":      {blob + "\n", blob + " || :\n"},
		"verification piped":                     {blob + "\n", blob + " | tee verify.log\n"},
		"verification in an and-list":            {blob + "\n", blob + " && echo verified\n"},
		"verification as a condition":            {blob + "\n", "          if " + strings.TrimLeft(blob, " ") + "; then echo verified; fi\n"},
		"verification negated":                   {blob + "\n", "          ! " + strings.TrimLeft(blob, " ") + "\n"},
		"verification continued and neutralised": {blob + "\n", strings.TrimSuffix(blob, " checksums.txt") + " \\\n            checksums.txt || echo unverified\n"},
		"checksum check that falls back":         {sum + "\n", sum + " || :\n"},
		"errexit switched off":                   {blob + "\n", "          set +e\n" + blob + "\n"},
		"errexit switched off by name":           {blob + "\n", "          set +o errexit\n" + blob + "\n"},
		"shell without errexit":                  {"      - name: Verify\n", "      - name: Verify\n        shell: bash {0}\n"},
		"create step that always runs":           {"      - name: Create\n", "      - name: Create\n        if: always()\n"},
		"create step that runs on failure":       {"      - name: Create\n", "      - name: Create\n        if: ${{ failure() }}\n"},
		"create step unless cancelled":           {"      - name: Create\n", "      - name: Create\n        if: ${{ !cancelled() }}\n"},
		"another step that runs after a failure": {"      - name: Verify\n", "      - if: ${{ success() || failure() }}\n        run: echo after\n      - name: Verify\n"},
		"no platforms call":                      {"    uses: ./.github/workflows/platforms.yml\n", "    runs-on: ubuntu-24.04\n"},
		"release job without the call":           {"needs: [tag, platforms]", "needs: [tag]"},
		"npm job without needs":                  {"    needs: [release, platforms]\n", ""},
		"publishing job with another name":       {"  npm-publish:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    name: npm-publish\n    needs: [release, platforms]\n", "  npm:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    name: npm\n    needs: [release]\n"},
		"pnpm in a job with another name":        {goodRelease[strings.Index(goodRelease, "  npm-publish:\n"):], "  ship:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    needs: [release]\n    runs-on: ubuntu-24.04\n    steps:\n      - run: pnpm publish\n"},
		"needs as a block list":                  {"needs: [tag, platforms]", "needs:\n      - tag\n      - platforms"},
		"publishing job that always runs":        {"    needs: [tag, platforms]\n", "    needs: [tag, platforms]\n    if: always()\n"},
		"release that is not a draft":            {" --draft --verify-tag", " --verify-tag"},
		"draft switched off":                     {" --draft --verify-tag", " --draft=false --verify-tag"},
		"verification after the create":          {verify + create, create + verify},
		"no checksum verification":               {"          sha256sum --check --strict checksums.txt\n", ""},
		"verification only in a comment":         {"          bin/cosign verify-blob", "          # bin/cosign verify-blob"},
		"no release created":                     {create, ""},
		"draft published by the workflow":        {create, create + "      - run: gh release edit \"$TAG\" --draft=false\n"},
		"no verification step":                   {verify, ""},
		"draft asset as a bare glob":             {" --verify-tag dist/*.tar.gz", " --verify-tag dist/release/secruna_* dist/*.tar.gz"},
		"draft asset as a quoted bare glob":      {" --verify-tag dist/*.tar.gz", " --verify-tag \"dist/*\""},
		"signature step without verification":    {"          bin/cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt\n", ""},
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

// actions/checkout can store the pushed annotated tag as a lightweight ref
// (it re-fetches "+<commit>:refs/tags/<tag>" when the tag ref does not name
// the commit), and the tag check refuses a lightweight tag. The tag job of
// release.yml therefore fetches the tag object itself before the check, and
// passes the commit that GITHUB_SHA names.
func TestReleaseTagJobFetchesTheAnnotatedTagObject(t *testing.T) {
	t.Parallel()

	release := readRepositoryFile(t, signingTree+"/"+signingFile)
	start, end := strings.Index(release, "\n  tag:\n"), strings.Index(release, "\n  build:\n")

	if start < 0 || end < start {
		t.Fatal("release.yml has no job tag before job build")
	}

	job := release[start:end]
	fetch := strings.Index(job, `fetch --no-tags --force origin "+refs/tags/$GITHUB_REF_NAME:refs/tags/$GITHUB_REF_NAME"`)
	check := strings.Index(job, " tag-verify ")

	switch {
	case fetch < 0:
		t.Fatal("job tag does not fetch the tag object refs/tags/$GITHUB_REF_NAME itself")
	case check < fetch:
		t.Fatal("job tag runs tag-verify before it fetches the tag object")
	case !strings.Contains(job, `commit=$(git rev-parse --verify "$GITHUB_SHA^{commit}")`):
		t.Fatal("job tag does not pass the commit that GITHUB_SHA names to tag-verify")
	}
}
