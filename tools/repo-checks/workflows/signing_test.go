// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// signingFile is the reusable workflow that signs a release; signingTree is the
// tree that is copied to the repository Secruna/release-workflows.
const (
	signingFile = ".github/workflows/build-sign.yml"
	signingTree = "tools/release-workflows"
	signingPath = "../../../" + signingTree + "/" + signingFile
)

// goodSigner is the shape the rules require of the workflow that signs: it
// starts only when it is called, runs the tag check in a job that the
// publishing job needs, and names the environment release itself.
const goodSigner = `name: build-sign
on:
  workflow_call:
    inputs:
      mode:
        type: string
        default: ""

permissions: {}

jobs:
  tag:
    name: tag
    runs-on: ubuntu-24.04
    environment: release
    permissions:
      contents: read
    steps:
      - run: bin/repo-checks tag-verify -tag "$GITHUB_REF_NAME" -commit "$GITHUB_SHA" -signers allowed_signers
  release:
    name: release
    needs: [tag]
    runs-on: ubuntu-24.04
    environment: release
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
`

// goodCaller is the shape the rules require of release.yml: it calls the
// signing workflow at a commit, in a job that needs the platforms call and that
// every publishing job needs.
const goodCaller = `name: release
on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  platforms:
    name: platforms
    uses: ./.github/workflows/platforms.yml
    permissions:
      contents: read
  build-sign:
    name: build-sign
    needs: [platforms]
    uses: Secruna/release-workflows/.github/workflows/build-sign.yml@` + sha + ` # v1
    permissions:
      contents: write
    with:
      mode: ${{ vars.RELEASE_MODE }}
    secrets:
      COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY }}
  npm-publish:
    if: ${{ vars.RELEASE_MODE == 'public' }}
    name: npm-publish
    needs: [build-sign, platforms]
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: npm publish --provenance dist/npm/cli
`

func callerAllowed() []string { return []string{"Secruna/release-workflows"} }

func TestSigningWorkflowAndItsCallerAreAccepted(t *testing.T) {
	t.Parallel()

	if got := workflows.CheckSigning(signingFile, goodSigner, nil); len(got) != 0 {
		t.Errorf("the signing workflow: violations = %v, want none", got)
	}

	if got := workflows.Check(".github/workflows/release.yml", goodCaller, callerAllowed()); len(got) != 0 {
		t.Errorf("the calling workflow: violations = %v, want none", got)
	}
}

// Each case is the designed signing workflow or its caller with one defect.
func TestSigningWorkflowRulesReportEachDefect(t *testing.T) {
	t.Parallel()

	call := "    needs: [platforms]\n    uses: Secruna/release-workflows/"

	for name, tc := range map[string]struct{ file, content, old, replacement, rule string }{
		"signer that also starts on a tag":     {signingFile, goodSigner, "on:\n", "on:\n  push:\n    tags: [\"v*\"]\n", workflows.RuleEnvironment},
		"signer that starts on a pull request": {signingFile, goodSigner, "  workflow_call:\n", "  workflow_call:\n  pull_request:\n", workflows.RuleEnvironment},
		"signer without the tag check":         {signingFile, goodSigner, "bin/repo-checks tag-verify", "bin/repo-checks workflows", workflows.RuleRelease},
		"signing job without the tag check":    {signingFile, goodSigner, "    needs: [tag]\n", "", workflows.RuleRelease},
		"signer release that is not a draft":   {signingFile, goodSigner, " --draft --verify-tag", " --verify-tag", workflows.RuleRelease},
		"signer verification that falls back":  {signingFile, goodSigner, "sha256sum --check --strict checksums.txt", "sha256sum --check --strict checksums.txt || :", workflows.RuleRelease},
		"signer public step in private mode":   {signingFile, goodSigner, "      - if: ${{ vars.RELEASE_MODE == 'public' }}\n        run: bin/cosign sign-blob", "      - run: bin/cosign sign-blob", workflows.RulePrivate},
		"signer named release.yml":             {".github/workflows/release.yml", goodSigner, "", "", workflows.RuleEnvironment},
		"call at a tag":                        {"release.yml", goodCaller, "@" + sha + " # v1", "@v1", workflows.RulePinned},
		"call that is not on the allow-list":   {"release.yml", goodCaller, "Secruna/release-workflows/", "acme/release-workflows/", workflows.RuleAllowed},
		"call from another workflow":           {"ci.yml", goodCaller, "", "", workflows.RuleEnvironment},
		"call without the platforms call":      {"release.yml", goodCaller, call, "    uses: Secruna/release-workflows/", workflows.RuleRelease},
		"publishing job without the call":      {"release.yml", goodCaller, "needs: [build-sign, platforms]", "needs: [platforms]", workflows.RuleRelease},
		"neither a call nor a draft release":   {"release.yml", goodCaller, "    uses: Secruna/release-workflows/.github/workflows/build-sign.yml@" + sha + " # v1\n", "    runs-on: ubuntu-24.04\n", workflows.RuleRelease},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(tc.content, tc.old) {
				t.Fatalf("the designed workflow does not contain %q", tc.old)
			}

			check := workflows.Check
			if tc.file == signingFile {
				check = workflows.CheckSigning
			}

			broken := strings.Replace(tc.content, tc.old, tc.replacement, 1)
			if got := rulesOf(check(tc.file, broken, callerAllowed())); !slices.Contains(got, tc.rule) {
				t.Fatalf("rules = %q, want %q among them", got, tc.rule)
			}
		})
	}
}

// checkTree runs the check on a tree that holds the given workflow files and
// the action allow-list of this repository.
func checkTree(t *testing.T, files map[string]string) (int, string) {
	t.Helper()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o750); err != nil {
		t.Fatal(err)
	}

	files[workflows.PolicyFile] = readRepositoryFile(t, workflows.PolicyFile)
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer

	code := workflows.Main(context.Background(), []string{"-root", root}, &stdout, &stderr)

	return code, stdout.String() + stderr.String()
}

var signingCallLine = regexp.MustCompile(`(?m)^    uses: Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40} # \S.*$`)

// The product workflow holds no signing step: release.yml of this repository
// calls the reusable signing workflow at a commit and neither signs, attests,
// creates a release nor builds the release binaries itself, and neither does a
// workflow of the tree that it calls. Two stated limits: job npm-publish
// builds once for comparison only (a release that skips publication) and
// publishes to npm under its own identity, and job ciwrappers signs its
// packages in a script.
func TestProductWorkflowHoldsNoSigningStep(t *testing.T) {
	t.Parallel()

	const file = ".github/workflows/release.yml"

	const platforms = ".github/workflows/platforms.yml"

	release := readRepositoryFile(t, file)
	if got := len(signingCallLine.FindAllString(release, -1)); got != 1 {
		t.Fatalf("release.yml calls the signing workflow at a commit %d times, want once", got)
	}

	tree := func(release string, extra ...string) map[string]string {
		files := map[string]string{file: release, platforms: readRepositoryFile(t, platforms)}
		for i := 0; i+1 < len(extra); i += 2 {
			files[extra[i]] = extra[i+1]
		}

		return files
	}

	if code, out := checkTree(t, tree(release)); code != kit.ExitClean {
		t.Fatalf("release.yml: exit code %d, want %d\n%s", code, kit.ExitClean, out)
	}

	job := "\n  again:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    needs: [platforms, build-sign]\n    runs-on: ubuntu-24.04\n    steps:\n"
	call := signingCallLine.FindString(release)

	// A workflow of the tagged commit that release.yml calls next to the signing
	// workflow is read as part of release.yml.
	const localSigner = ".github/workflows/x.yml"

	localCall := "\n  x:\n    if: ${{ vars.RELEASE_MODE == 'public' }}\n    needs: [platforms, build-sign]\n    uses: ./" + localSigner + "\n    permissions:\n      contents: read\n      id-token: write\n"
	signs := "name: x\non:\n  workflow_call:\n\npermissions: {}\n\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - run: bin/cosign sign-blob --yes --bundle x.sigstore.json x\n"

	for name, files := range map[string]map[string]string{
		"local workflow that signs":     tree(release+localCall, localSigner, signs),
		"local workflow that is absent": tree(release + localCall),
		"npm-publish that publishes":    tree(strings.Replace(release, "bin/goreleaser release --clean --skip=publish,docker,announce", "bin/goreleaser release --clean", 1)),
		"npm-publish that builds":       tree(strings.Replace(release, "bin/goreleaser release --clean --skip=publish,docker,announce", "bin/goreleaser build --clean", 1)),
	} {
		code, out := checkTree(t, files)
		if code != kit.ExitViolation || !strings.Contains(out, "W15 ") {
			t.Errorf("%s: exit code %d, want %d and rule W15\n%s", name, code, kit.ExitViolation, out)
		}
	}

	for name, broken := range map[string]string{
		"keyless signature":        release + job + "      - run: bin/cosign sign-blob --yes --bundle x.sigstore.json x\n",
		"image signature":          release + job + "      - run: bin/cosign sign --yes \"$ref\"\n",
		"signed attestation":       release + job + "      - run: bin/cosign attest --yes --type spdxjson --predicate sbom.json \"$ref\"\n",
		"provenance action":        release + job + "      - uses: actions/attest@" + sha + " # v1\n",
		"release created here":     release + job + "      - run: gh release upload \"$GITHUB_REF_NAME\" dist/release/extra.txt\n",
		"release build here":       release + job + "      - run: bin/goreleaser release --clean --skip=publish,docker,announce\n",
		"key signature":            release + job + "      - env:\n          COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY }}\n        run: bin/cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY --tlog-upload=false --use-signing-config=false --output-signature x.sig x\n",
		"call of a local workflow": strings.Replace(release, call, "    uses: ./.github/workflows/build-sign.yml", 1),
		"call of another file":     strings.Replace(release, "build-sign.yml@", "build.yml@", 1),
	} {
		code, out := checkTree(t, tree(broken))
		if code != kit.ExitViolation || !strings.Contains(out, "W15 ") {
			t.Errorf("%s: exit code %d, want %d and rule W15\n%s", name, code, kit.ExitViolation, out)
		}
	}
}

// installMatrixIdentity reports whether every keyless verification in the
// install matrix names the reusable signing workflow and the calling
// repository, and none names release.yml, which signed before.
func installMatrixIdentity(text string) bool {
	const published = `'^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`

	args := regexp.MustCompile(`--certificate-identity-regexp (\S+)`).FindAllStringSubmatch(text, -1)
	assignments := regexp.MustCompile(`(?m)^\s*identity=(\S+)`).FindAllStringSubmatch(text, -1)

	if len(args) == 0 || strings.Contains(text, "--certificate-identity ") || regexp.MustCompile(`release(\\)?\.yml@`).MatchString(text) ||
		strings.Count(text, "--certificate-github-workflow-repository Secruna/secruna ") != len(args) {
		return false
	}

	for _, assignment := range assignments {
		if assignment[1] != published {
			return false
		}
	}

	for _, arg := range args {
		if arg[1] != published && (arg[1] != `"$identity"` || len(assignments) == 0) {
			return false
		}
	}

	return true
}

// The release-candidate cells of the install matrix verify the signature and
// the images with the identity of the reusable signing workflow only.
func TestInstallMatrixVerifiesTheSigningWorkflowIdentity(t *testing.T) {
	t.Parallel()

	matrix := readRepositoryFile(t, ".github/workflows/install-matrix.yml")
	if !installMatrixIdentity(matrix) {
		t.Fatal("install-matrix.yml: a keyless verification does not name the reusable signing workflow and secruna/secruna")
	}

	old := `'^https://github\.com/Secruna/secruna/\.github/workflows/release\.yml@refs/tags/v[0-9.]+$'`
	for name, broken := range map[string]string{
		"archive identity of release.yml": strings.Replace(matrix, "--certificate-identity-regexp '^https", "--certificate-identity-regexp "+old+" #", 1),
		"image identity of release.yml":   strings.Replace(matrix, "identity='^https", "identity="+old+" #", 1),
		"no calling repository":           strings.Replace(matrix, "--certificate-github-workflow-repository Secruna/secruna ", "", 1),
		"exact identity":                  strings.Replace(matrix, "--certificate-identity-regexp ", "--certificate-identity ", 1),
	} {
		if broken == matrix {
			t.Fatalf("%s: the install matrix does not contain the line to change", name)
		}

		if installMatrixIdentity(broken) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The hardening check passes on the tree of the reusable workflow, which has
// no ci.yml, guard.yml or names.yml, and fails when the tree is not one of
// reusable workflows only or when the workflow loses a protection.
func TestSigningTreePassesTheCheck(t *testing.T) {
	t.Parallel()

	signer := readRepositoryFile(t, signingTree+"/"+signingFile)
	policy := readRepositoryFile(t, signingTree+"/"+workflows.PolicyFile)

	var stdout, stderr bytes.Buffer
	if code := workflows.Main(context.Background(), []string{"-root", "../../../" + signingTree}, &stdout, &stderr); code != kit.ExitClean {
		t.Fatalf("exit code %d, want %d\n%s%s", code, kit.ExitClean, stdout.String(), stderr.String())
	}

	if !workflows.ReusableTree([]string{"-root", "../../../" + signingTree}) || workflows.ReusableTree([]string{"-root", "../../.."}) {
		t.Fatal("the signing tree must count as a tree of reusable workflows only, and this repository must not")
	}

	product := workflows.AllowedActions(readRepositoryFile(t, workflows.PolicyFile))
	for _, action := range workflows.AllowedActions(policy) {
		if !slices.Contains(product, action) {
			t.Errorf("%s is allowed in the signing tree and not in %s", action, workflows.PolicyFile)
		}
	}

	published := `identity='^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`
	if !strings.Contains(signer, published) || strings.Contains(signer, "/workflows/release.yml@") {
		t.Fatal("the signing workflow must verify with the identity of the reusable workflow and never with that of release.yml")
	}

	for name, broken := range map[string]string{
		"starts on a tag as well":      strings.Replace(signer, "on:\n", "on:\n  push:\n    tags: [\"v*\"]\n", 1),
		"identity of release.yml":      strings.Replace(signer, published, `identity="https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/$GITHUB_REF_NAME"`, 1),
		"tag check removed":            strings.ReplaceAll(signer, " tag-verify ", " workflows "),
		"unpinned provenance step":     regexp.MustCompile(`actions/attest@[0-9a-f]{40}`).ReplaceAllString(signer, "actions/attest@v4"),
		"provenance in every mode":     strings.Replace(signer, "        if: ${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}\n        uses: actions/attest@", "        uses: actions/attest@", 1),
		"provenance in a rehearsal":    strings.Replace(signer, "        if: ${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}\n        uses: actions/attest@", "        if: ${{ vars.RELEASE_MODE == 'public' }}\n        uses: actions/attest@", 1),
		"draft in a rehearsal":         strings.Replace(signer, "if: ${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: >-\n          gh release create", "if: ${{ vars.RELEASE_MODE == 'public' }}\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: >-\n          gh release create", 1),
		"images pushed in a rehearsal": strings.Replace(signer, "id: publish-images\n        if: ${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}", "id: publish-images\n        if: ${{ vars.RELEASE_MODE == 'public' }}", 1),
		"draft published by itself":    strings.Replace(signer, " --draft --verify-tag", " --verify-tag", 1),
		// A bare secruna_* also names goreleaser's build directories, which gh release create cannot upload.
		"draft with a bare glob": strings.Replace(signer, "dist/release/secruna_*.tar.gz dist/release/secruna_*.zip dist/release/secruna_*.spdx.json\n          dist/release/checksums.txt dist/release/checksums.txt.sigstore.json", "dist/release/secruna_* dist/release/checksums.txt dist/release/checksums.txt.sigstore.json", 1),
	} {
		if broken == signer {
			t.Errorf("%s: the signing workflow lacks the text this case changes", name)

			continue
		}

		root := t.TempDir()
		for file, content := range map[string]string{signingFile: broken, workflows.PolicyFile: policy} {
			path := filepath.Join(root, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		var out bytes.Buffer
		if code := workflows.Main(context.Background(), []string{"-root", root}, &out, &out); code != kit.ExitViolation {
			t.Errorf("%s: exit code %d, want %d\n%s", name, code, kit.ExitViolation, out.String())
		}

		// Only a tree whose every workflow starts on workflow_call alone is spared the checks of ci.yml and guard.yml.
		if reusable := workflows.ReusableTree([]string{"-root", root}); reusable != (name != "starts on a tag as well") {
			t.Errorf("%s: a tree of reusable workflows only = %v", name, reusable)
		}
	}
}
