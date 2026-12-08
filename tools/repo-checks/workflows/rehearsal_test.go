// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const rehearsalPath = ".github/workflows/" + workflows.RehearsalFile

func rehearsalViolations(file, content string) []string {
	var rules []string

	for _, v := range workflows.Check(file, content, []string{"Secruna/secruna", "Secruna/release-workflows", "actions/checkout", "step-security/harden-runner", "actions/attest"}) {
		if v.Rule == workflows.RuleRehearsal {
			rules = append(rules, v.Text)
		}
	}

	return rules
}

// The rehearsal of this repository passes the check together with the rest of the tree, and
// rule W16 refuses each way in which it could publish, sign by itself or read more than it needs.
func TestRehearsalCannotPublish(t *testing.T) {
	t.Parallel()

	rehearsal := readRepositoryFile(t, rehearsalPath)
	if got := rehearsalViolations(rehearsalPath, rehearsal); len(got) != 0 {
		t.Fatalf("release-rehearsal.yml: %q", got)
	}

	files := map[string]string{rehearsalPath: rehearsal, ".github/workflows/release.yml": readRepositoryFile(t, ".github/workflows/release.yml"), ".github/workflows/platforms.yml": readRepositoryFile(t, ".github/workflows/platforms.yml")}
	if code, out := checkTree(t, files); code != kit.ExitClean {
		t.Fatalf("exit code %d, want %d\n%s", code, kit.ExitClean, out)
	}

	job := "\n  extra:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - run: "
	call := "    uses: Secruna/secruna/.github/workflows/build-sign.yml@"

	for name, broken := range map[string]string{
		"no dry run":              strings.Replace(rehearsal, "      dry-run: true\n", "      dry-run: false\n", 1),
		"dry run left out":        strings.Replace(rehearsal, "      dry-run: true\n", "", 1),
		"dry run from an input":   strings.Replace(rehearsal, "      dry-run: true\n", "      dry-run: ${{ inputs.publish != 'yes' }}\n", 1),
		"secrets inherited":       strings.Replace(rehearsal, "    secrets:\n      COSIGN_PRIVATE_KEY:", "    secrets: inherit\n    xsecrets:\n      COSIGN_PRIVATE_KEY:", 1),
		"secret renamed":          strings.Replace(rehearsal, "MACOS_SIGN_P12: ${{ secrets.MACOS_SIGN_P12 }}", "MACOS_SIGN_P12: ${{ secrets.NPM_TOKEN }}", 1),
		"other secret":            strings.Replace(rehearsal, "      HOMEBREW_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}\n", "      HOMEBREW_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}\n      ACTION_MIRROR_TOKEN: ${{ secrets.ACTION_MIRROR_TOKEN }}\n", 1),
		"tag trigger":             strings.Replace(rehearsal, "  push:\n    branches: [\"rehearsal/**\"]\n", "  push:\n    tags: [\"v*\"]\n", 1),
		"any branch":              strings.Replace(rehearsal, `branches: ["rehearsal/**"]`, `branches: ["**"]`, 1),
		"main":                    strings.Replace(rehearsal, `branches: ["rehearsal/**"]`, `branches: [main]`, 1),
		"pull request trigger":    strings.Replace(rehearsal, "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", 1),
		"called by others":        strings.Replace(rehearsal, "  workflow_dispatch:\n", "  workflow_dispatch:\n  workflow_call:\n", 1),
		"environment":             strings.Replace(rehearsal, "    name: pin\n", "    name: pin\n    environment: release\n", 1),
		"second call":             rehearsal + "\n  again:\n" + call + strings.Repeat("0", 40) + " # again\n    with:\n      dry-run: true\n",
		"write grant to a step":   strings.Replace(rehearsal, "    timeout-minutes: 10\n    permissions:\n      contents: read\n", "    timeout-minutes: 10\n    permissions:\n      contents: write\n", 1),
		"release created":         rehearsal + job + "gh release create v0 --draft dist/*\n",
		"release listed":          rehearsal + job + "gh release view v0\n",
		"image pushed":            rehearsal + job + "docker push ghcr.io/secruna/secruna:x\n",
		"registry login":          rehearsal + job + "docker login ghcr.io\n",
		"npm":                     rehearsal + job + "npm publish dist/npm/cli\n",
		"tag pushed":              rehearsal + job + "git push origin v0\n",
		"tag made":                rehearsal + job + "git tag v0\n",
		"signed by the rehearsal": rehearsal + job + "bin/cosign sign-blob --yes --bundle x.sigstore.json x\n",
		"built by the rehearsal":  rehearsal + job + "bin/goreleaser release --clean --skip=publish\n",
		"api write":               rehearsal + job + "gh api -X POST repos/Secruna/secruna/git/refs -f ref=refs/tags/v0\n",
		"attestation":             strings.Replace(rehearsal, "      - name: Check out\n", "      - uses: actions/attest@"+strings.Repeat("1", 40)+" # v4\n      - name: Check out\n", 1),
	} {
		if broken == rehearsal {
			t.Errorf("%s: the rehearsal lacks the text this case changes", name)

			continue
		}

		if len(rehearsalViolations(rehearsalPath, broken)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}

	// Only the rehearsal calls the rehearsal signer; release.yml never passes dry-run.
	signer := call + strings.Repeat("0", 40) + " # x\n"
	for name, tc := range map[string]struct{ file, content string }{
		"rehearsal signer called by ci.yml": {"ci.yml", "name: ci\non:\n  push:\n\npermissions: {}\n\njobs:\n  x:\n" + signer + "    with:\n      dry-run: true\n"},
		"this repository as an action":      {"ci.yml", "name: ci\non:\n  push:\n\npermissions: {}\n\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: Secruna/secruna/integrations/scan-action@" + strings.Repeat("0", 40) + " # v1\n"},
		"release.yml passes dry-run":        {"release.yml", strings.Replace(readRepositoryFile(t, ".github/workflows/release.yml"), "      mode: ${{ vars.RELEASE_MODE }}\n", "      mode: ${{ vars.RELEASE_MODE }}\n      dry-run: true\n", 1)},
	} {
		if len(rehearsalViolations(tc.file, tc.content)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// In the signing workflow, every step that writes outside the runner is skipped in a rehearsal,
// the input dry-run is false unless set, and job tag refuses a rehearsal outside a branch.
func TestSigningWorkflowSkipsPublicationInARehearsal(t *testing.T) {
	t.Parallel()

	signer := readRepositoryFile(t, signingTree+"/"+signingFile)
	if got := workflows.CheckSigning(signingFile, signer, workflows.AllowedActions(readRepositoryFile(t, signingTree+"/"+workflows.PolicyFile))); len(got) != 0 {
		t.Fatalf("build-sign.yml: %v", got)
	}

	release := "${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}"
	for _, step := range []string{"id: provenance", "id: public-installer-sign", "id: publish-images", "- name: Bind wrapper image digest", "- name: Create the release as a draft"} {
		at := strings.Index(signer, step)
		if at < 0 || !strings.Contains(signer[at:at+400], "if: "+release) {
			t.Errorf("%q does not run only in a release that is not a rehearsal", step)
		}
	}

	for name, broken := range map[string]string{
		"draft in a rehearsal":          strings.Replace(signer, "if: "+release+"\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: >-", "if: ${{ vars.RELEASE_MODE == 'public' || !inputs.dry-run }}\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: >-", 1),
		"images in a rehearsal":         strings.Replace(signer, "id: publish-images\n        if: "+release, "id: publish-images\n        if: ${{ vars.RELEASE_MODE == 'public' }}", 1),
		"image attested in a rehearsal": strings.Replace(signer, "      - name: One SPDX SBOM per archive (syft)\n", "      - name: Attest\n        if: ${{ vars.RELEASE_MODE == 'public' && inputs.dry-run }}\n        run: bin/cosign attest --yes --type spdxjson --predicate x.json \"$ref\"\n      - name: One SPDX SBOM per archive (syft)\n", 1),
		"dry run on by default":         strings.Replace(signer, "        type: boolean\n        default: false\n", "        type: boolean\n        default: true\n", 1),
		"dry run as a string":           strings.Replace(signer, "        type: boolean\n        default: false\n", "        type: string\n        default: \"false\"\n", 1),
		"rehearsal on a tag":            strings.Replace(signer, "            true/refs/heads/*) test", "            true/refs/*) test", 1),
		"rehearsal in private mode":     strings.Replace(signer, `test "$RELEASE_MODE" = public || { echo "::error::a rehearsal needs RELEASE_MODE public"; exit 1; } ;;`, ";;", 1),
		"release on a branch":           strings.Replace(signer, "            false/refs/tags/*) ;;", "            false/refs/*) ;;", 1),
		"tag check without the switch":  strings.Replace(signer, "          DRY_RUN: ${{ inputs.dry-run }}\n        run: |\n          case \"$RELEASE_MODE\" in", "        run: |\n          case \"$RELEASE_MODE\" in", 1),
		"new push step":                 strings.Replace(signer, "      - name: One SPDX SBOM per archive (syft)\n", "      - name: Push\n        if: ${{ vars.RELEASE_MODE == 'public' }}\n        run: docker push ghcr.io/secruna/secruna:x\n      - name: One SPDX SBOM per archive (syft)\n", 1),
	} {
		if broken == signer {
			t.Errorf("%s: the signing workflow lacks the text this case changes", name)

			continue
		}

		got := workflows.CheckSigning(signingFile, broken, workflows.AllowedActions(readRepositoryFile(t, signingTree+"/"+workflows.PolicyFile)))
		if !slices.ContainsFunc(got, func(v workflows.Violation) bool {
			return v.Rule == workflows.RuleRehearsal || v.Rule == workflows.RuleImages
		}) {
			t.Errorf("%s: accepted (%v)", name, got)
		}
	}
}
