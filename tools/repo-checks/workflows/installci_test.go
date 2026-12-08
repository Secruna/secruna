// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const (
	privateCondition = "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}"
	// releaseCondition is public mode in a release that is not a rehearsal (rule W16): the installer
	// verifies the tag's identity, which a rehearsal does not have.
	releaseCondition    = "${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}"
	installerPrivate    = "tools/go run ./tools/gen/installci --release dist/release --cosign bin/cosign --key release/cosign.pub"
	installerSignKey    = "bin/cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY --tlog-upload=false --use-signing-config=false --output-signature dist/release/install-ci.sh.sig dist/release/install-ci.sh"
	installerVerifyKey  = "bin/cosign verify-blob --key release/cosign.pub --signature dist/release/install-ci.sh.sig --insecure-ignore-tlog=true dist/release/install-ci.sh"
	installerSignPublic = "bin/cosign sign-blob --yes --bundle dist/release/install-ci.sh.sigstore.json dist/release/install-ci.sh"
)

func installerRefused(t *testing.T, condition, command string) bool {
	t.Helper()
	content := goodRelease + "  installer:\n    steps:\n      - if: " + condition + "\n        run: |\n          " + strings.ReplaceAll(command, "\n", "\n          ") + "\n"
	refused := false
	for _, v := range workflows.Check("release.yml", content, nil) {
		refused = refused || v.Rule == workflows.RulePrivate
	}
	return refused
}

func TestInstallerVerificationCommand(t *testing.T) {
	private := installerPrivate
	public := strings.TrimSuffix(private, " --key release/cosign.pub")
	for _, tc := range []struct {
		name, command, condition string
		refused                  bool
	}{
		{"committed key", private, privateCondition, false},
		{"committed key without mode guard", private, "", true},
		{"committed key in public mode", private, publicCondition, true},
		{"public keyless", public, publicCondition, false},
		{"private keyless", public, "", true},
		{"private keyless guarded", public, privateCondition, true},
		{"loose public guard", public, "${{ vars.RELEASE_MODE != 'private' }}", true},
		{"replacement key", strings.Replace(private, "release/cosign.pub", "/tmp/alternate.pub", 1), privateCondition, true},
		{"generated key", strings.Replace(private, "release/cosign.pub", `"$RUNNER_TEMP/private-signing/cosign.pub"`, 1), privateCondition, true},
		{"different verifier", strings.Replace(private, "--cosign bin/cosign", "--cosign /tmp/verifier", 1), privateCondition, true},
		{"extra verifier flag", private + " --cosign /tmp/verifier", privateCondition, true},
		{"extra key flag", private + " --key /tmp/alternate.pub", privateCondition, true},
		{"keyless override", private + ` --key ""`, privateCondition, true},
		{"shell suffix", private + " || true", privateCondition, true},
		{"shell prefix", "echo " + private, privateCondition, true},
		{"key replacement suffix", private + "; cp /tmp/alternate.pub release/cosign.pub", privateCondition, true},
		{"key replacement line", private + "\ncp /tmp/alternate.pub release/cosign.pub", privateCondition, true},
		{"generated production key", "bin/cosign generate-key-pair\n" + private, privateCondition, true},
		{"transparency log", private + "\nbin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig dist/release/checksums.txt", privateCondition, true},
		{"transparency log address", private + "\nbin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt --rekor-url https://rekor.sigstore.dev", privateCondition, true},
		{"log access", private + "\ncurl https://rekor.sigstore.dev", privateCondition, true},
		// A generator built or copied elsewhere is recognised by its verifier flag, not its source path.
		{"prebuilt generator", "./gen --release dist/release --cosign /tmp/verifier --key release/cosign.pub", privateCondition, true},
		{"prebuilt generator single dash", "./gen -release dist/release -cosign=/tmp/verifier", publicCondition, true},
		{"prebuilt generator equals", "./gen --cosign=/tmp/verifier", privateCondition, true},
		{"generator build", "go build -o /tmp/gen ./tools/gen/installci", privateCondition, true},
		{"generator by package name", "cd tools/gen && go run ./installci --release ../../dist/release", privateCondition, true},
		{"dry run is a rehearsal", strings.Replace(private, "installci ", "installci --dry-run ", 1), privateCondition, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if refused := installerRefused(t, tc.condition, tc.command); refused != tc.refused {
				t.Fatalf("W13 refused=%v, want %v", refused, tc.refused)
			}
		})
	}
}

func TestInstallerSignatureCommand(t *testing.T) {
	for _, tc := range []struct {
		name, command, condition string
		refused                  bool
	}{
		{"private signature and verification", installerSignKey + "\n" + installerVerifyKey, privateCondition, false},
		{"public keyless signature", installerSignPublic, publicCondition, false},
		{"public keyless signature in private mode", installerSignPublic, privateCondition, true},
		{"replacement verification key", strings.Replace(installerVerifyKey, "release/cosign.pub", "/tmp/alternate.pub", 1), privateCondition, true},
		{"verification with log access", strings.Replace(installerVerifyKey, " --insecure-ignore-tlog=true", "", 1), privateCondition, true},
		{"signature with log upload", strings.Replace(installerSignKey, " --tlog-upload=false", "", 1), privateCondition, true},
		{"generated signing key", strings.Replace(installerSignKey, "env://COSIGN_PRIVATE_KEY", `"$RUNNER_TEMP/private-signing/cosign.key"`, 1), privateCondition, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if refused := installerRefused(t, tc.condition, tc.command); refused != tc.refused {
				t.Fatalf("W13 refused=%v, want %v", refused, tc.refused)
			}
		})
	}
}

func TestReleaseInstallerVerificationModes(t *testing.T) {
	w := releaseModeWorkflow(t)
	public := strings.TrimSuffix(installerPrivate, " --key release/cosign.pub")
	want := map[string]struct{ condition, run string }{
		"private-installer":      {privateCondition, installerPrivate},
		"public-installer":       {releaseCondition, public},
		"private-installer-sign": {privateCondition, installerSignKey + "\n" + installerVerifyKey},
		"public-installer-sign":  {releaseCondition, installerSignPublic},
	}
	found := map[string]bool{}
	for _, step := range w.Jobs["release"].Steps {
		spec, ok := want[step.ID]
		if !ok {
			continue
		}
		found[step.ID] = true
		run := strings.TrimSpace(step.Run)
		if step.ID == "public-installer-sign" {
			run = strings.SplitN(run, "\n", 2)[0]
		}
		if step.If != spec.condition || run != spec.run {
			t.Errorf("%s does not use the constrained command and mode guard", step.ID)
		}
	}
	for id := range want {
		if !found[id] {
			t.Errorf("missing %s", id)
		}
	}
}

// The installer's own signature is published beside it, so its pinned digest has a signed source.
func TestReleaseInstallerSignatureAssets(t *testing.T) {
	w := releaseModeWorkflow(t)
	verify := ""
	assets := map[string]string{}
	for _, step := range w.Jobs["release"].Steps {
		if step.ID == "public-installer-sign" {
			verify = step.Run
		}
		if strings.Contains(step.Run, "gh release create") {
			assets[step.If] = step.Run
		}
	}
	if !strings.Contains(verify, "verify-blob --bundle dist/release/install-ci.sh.sigstore.json") || !strings.Contains(verify, "--certificate-oidc-issuer https://token.actions.githubusercontent.com dist/release/install-ci.sh") {
		t.Error("public installer signature is not verified after signing")
	}
	for condition, file := range map[string]string{privateCondition: "dist/release/install-ci.sh.sig", releaseCondition: "dist/release/install-ci.sh.sigstore.json"} {
		if !strings.Contains(assets[condition], file+" ") && !strings.HasSuffix(strings.TrimSpace(assets[condition]), file) {
			t.Errorf("draft for %s does not attach %s", condition, file)
		}
	}
}
