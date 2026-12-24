// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

func refusedByW13(file, content string) bool {
	for _, v := range workflows.Check(file, content, nil) {
		if v.Rule == workflows.RulePrivate {
			return true
		}
	}
	return false
}

func releaseText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Registry clients, the attestation API, the transparency log, OIDC token
// requests and cosign called through a variable are public channels too.
func TestPrivateModeRefusesOtherChannelForms(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{
		`gh api repos/$GITHUB_REPOSITORY/attestations -f bundle=@b.json`,
		`crane push image.tar "$REGISTRY/app"`, `oras push "$REGISTRY/app" file`,
		`podman push "$IMAGE"`, `ko publish ./cmd/app`, `ko build ./cmd/app`, `skopeo copy a "$REGISTRY"`,
		`rekor-cli upload --artifact checksums.txt`,
		`pnpm publish`, `yarn publish`, `bun publish`, `curl -T p.tgz https://registry.npmjs.org/app`,
		`docker image push "$IMAGE"`, `buildah push "$IMAGE"`, `regctl image copy a "$REGISTRY"`,
		`bin/cosign upload blob -f a "$REGISTRY"`, `bin/cosign copy a "$REGISTRY"`, `"$COSIGN" attach sbom --sbom s "$IMAGE"`,
		`"$COSIGN" sign-blob --yes checksums.txt`, `${COSIGN} sign "$IMAGE"`, `"$COSIGN" attest --predicate p "$IMAGE"`,
		`$COSIGN verify-blob --bundle b checksums.txt`,
		`curl -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL"`,
	} {
		for _, condition := range []string{"", publicCondition} {
			content := goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - if: " + condition + "\n        run: |\n          " + operation + "\n"
			if refused := refusedByW13("release.yml", content); refused != (condition == "") {
				t.Errorf("operation %q condition %q: refused=%v", operation, condition, refused)
			}
		}
	}
}

func TestPrivateModeRefusesUnguardedReusableWorkflows(t *testing.T) {
	t.Parallel()
	job := "  ship:\n    uses: acme/pipelines/.github/workflows/ship.yml@0123456789abcdef0123456789abcdef01234567\n"
	if !refusedByW13("release.yml", goodRelease+job) {
		t.Error("unguarded reusable workflow accepted")
	}
	if refusedByW13("release.yml", goodRelease+strings.Replace(job, "    uses:", "    if: "+publicCondition+"\n    uses:", 1)) {
		t.Error("public-only reusable workflow refused")
	}
}

// The trust anchor cannot be written through its directory, by a uses: step,
// or replaced by a key injected into the environment of later steps.
func TestTrustAnchorDirectoryAndKeyInjectionRefused(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		"cd release && cp k cosign.pub", "cp k release/", "cp k ./release", `mv k "./release/"`,
		"pushd release", "git -C release add .", "cp k cosign.pub",
		`echo "COSIGN_PRIVATE_KEY=$K" >> "$GITHUB_ENV"`,
	} {
		content := goodRelease + "  extra:\n    if: " + publicCondition + "\n    steps:\n      - run: |\n          " + command + "\n"
		if !refusedByW13("release.yml", content) {
			t.Errorf("accepted %q", command)
		}
		if !refusedByW13("ci.yml", goodWorkflow+"      - run: |\n          "+command+"\n") && command != "cp k cosign.pub" && !strings.Contains(command, "GITHUB_ENV") {
			t.Errorf("accepted %q in another workflow", command)
		}
	}
	for _, step := range []string{
		"      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567\n        with:\n          path: release/cosign.pub\n",
		"      - env:\n          COSIGN_PRIVATE_KEY: ${{ env.GENERATED }}\n        run: true\n",
	} {
		content := goodRelease + "  extra:\n    if: " + publicCondition + "\n    steps:\n" + step
		if !refusedByW13("release.yml", content) {
			t.Errorf("accepted step %q", step)
		}
	}
}

// Each flag that keeps a key signature off the transparency log and away from
// Sigstore services is enforced in the real workflow.
func TestKeySigningOfflineFlagsEnforced(t *testing.T) {
	t.Parallel()
	text := releaseText(t)
	if refusedByW13(signingFile, text) {
		t.Fatal("release.yml itself is refused")
	}
	for _, flag := range []string{" --tlog-upload=false", " --use-signing-config=false", " --insecure-ignore-tlog=true"} {
		for _, key := range []string{"--key env://COSIGN_PRIVATE_KEY", `--key "$RUNNER_TEMP/private-signing/cosign.key"`, "--key release/cosign.pub", `--key "$RUNNER_TEMP/private-signing/cosign.pub"`} {
			start := strings.Index(text, key)
			if start < 0 {
				t.Fatalf("release.yml lacks %q", key)
			}
			end := start + strings.Index(text[start:], "\n")
			line := text[start:end]
			if !strings.Contains(line, flag) {
				continue
			}
			broken := text[:start] + strings.Replace(line, flag, "", 1) + text[end:]
			if !refusedByW13(signingFile, broken) {
				t.Errorf("removing %q after %q was accepted", flag, key)
			}
		}
	}
}

// The private draft needs its own signature verification and checksum check;
// the public verification step does not run in private mode.
func TestPrivateDraftNeedsPrivateVerification(t *testing.T) {
	t.Parallel()
	text := releaseText(t)
	for name, cut := range map[string][2]string{
		"no private verify-blob": {"          bin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt\n", ""},
		"no private checksum check": {
			"        id: private-verify\n        if: ${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}\n        working-directory: dist/release\n        run: |\n          sha256sum --check --strict checksums.txt\n",
			"        id: private-verify\n        if: ${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}\n        working-directory: dist/release\n        run: |\n",
		},
		"private checksum check in a comment": {
			"        id: private-verify\n        if: ${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}\n        working-directory: dist/release\n        run: |\n          sha256sum --check",
			"        id: private-verify\n        if: ${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}\n        working-directory: dist/release\n        run: |\n          true # sha256sum --check",
		},
	} {
		if !strings.Contains(text, cut[0]) {
			t.Fatalf("%s: release.yml lacks the expected text", name)
		}
		if !refusedByW13(signingFile, strings.Replace(text, cut[0], cut[1], 1)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The release job stops when the environment `release` and the repository
// resolve RELEASE_MODE differently, so job-level and step-level conditions agree.
func TestReleaseModeScopesAgree(t *testing.T) {
	t.Parallel()
	w := releaseModeWorkflow(t)
	// The calling job has no environment, so the mode it passes is the repository-level one; the
	// signing workflow reads it for the job-level condition of the private dry run.
	caller := readRepositoryFile(t, ".github/workflows/release.yml")
	if !strings.Contains(caller, "    with:\n      mode: ${{ vars.RELEASE_MODE }}\n") || w.Jobs["build-sign"].Environment != "" {
		t.Fatal("the job that calls the signing workflow must pass the repository-level mode and use no environment")
	}
	if !strings.Contains(releaseText(t), "    inputs:\n      mode:\n") || w.Jobs["private-self-test"].If != "${{ inputs.mode == '' || inputs.mode == 'private' }}" {
		t.Fatal("the signing workflow must take the mode as an input and read it for the private dry run")
	}
	script := ""
	for i, step := range w.Jobs["release"].Steps {
		if step.ID == "mode-scope" {
			script = step.Run
			if step.If != "" || i > 0 || step.Env["REPOSITORY_MODE"] != "${{ inputs.mode }}" || step.Env["ENVIRONMENT_MODE"] != "${{ vars.RELEASE_MODE }}" {
				t.Errorf("mode-scope must be the unconditional first step comparing both scopes: %+v", step)
			}
		}
	}
	if script == "" {
		t.Fatal("missing mode-scope step")
	}
	for _, tc := range []struct {
		repository, environment string
		ok                      bool
	}{{"", "", true}, {"private", "private", true}, {"public", "public", true}, {"", "public", false}, {"public", "private", false}, {"private", "", false}} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "REPOSITORY_MODE=" + tc.repository, "ENVIRONMENT_MODE=" + tc.environment}
		if err := cmd.Run(); (err == nil) != tc.ok {
			t.Errorf("repository %q environment %q: err=%v", tc.repository, tc.environment, err)
		}
	}
}
