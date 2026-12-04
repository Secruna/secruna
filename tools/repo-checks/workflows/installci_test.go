// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

func TestInstallerVerificationCommand(t *testing.T) {
	const private = "tools/go run ./tools/gen/installci --dry-run --release dist/release --cosign bin/cosign --key release/cosign.pub"
	public := strings.TrimSuffix(private, " --key release/cosign.pub")
	for _, tc := range []struct {
		name, command, condition string
		refused                  bool
	}{
		{"committed key", private, "", false},
		{"public keyless", public, publicCondition, false},
		{"private keyless", public, "", true},
		{"loose public guard", public, "${{ vars.RELEASE_MODE != 'private' }}", true},
		{"replacement key", strings.Replace(private, "release/cosign.pub", "/tmp/alternate.pub", 1), "", true},
		{"generated key", strings.Replace(private, "release/cosign.pub", `"$RUNNER_TEMP/private-signing/cosign.pub"`, 1), "", true},
		{"different verifier", strings.Replace(private, "--cosign bin/cosign", "--cosign /tmp/verifier", 1), "", true},
		{"extra verifier flag", private + " --cosign /tmp/verifier", "", true},
		{"extra key flag", private + " --key /tmp/alternate.pub", "", true},
		{"keyless override", private + ` --key ""`, "", true},
		{"shell suffix", private + " || true", "", true},
		{"shell prefix", "echo " + private, "", true},
		{"key replacement suffix", private + "; cp /tmp/alternate.pub release/cosign.pub", "", true},
		{"key replacement line", private + "\ncp /tmp/alternate.pub release/cosign.pub", "", true},
		{"generated production key", "bin/cosign generate-key-pair\n" + private, "", true},
		{"transparency log", private + "\nbin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig dist/release/checksums.txt", "", true},
		{"log access", private + "\ncurl https://rekor.sigstore.dev", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := goodRelease + "  installer:\n    steps:\n      - if: " + tc.condition + "\n        run: |\n          " + strings.ReplaceAll(tc.command, "\n", "\n          ") + "\n"
			refused := false
			for _, v := range workflows.Check("release.yml", content, nil) {
				refused = refused || v.Rule == workflows.RulePrivate
			}
			if refused != tc.refused {
				t.Fatalf("W13 refused=%v, want %v", refused, tc.refused)
			}
		})
	}
}

func TestReleaseInstallerVerificationModes(t *testing.T) {
	w := releaseModeWorkflow(t)
	for _, mode := range []string{"private", "public"} {
		found := false
		for _, step := range w.Jobs["release"].Steps {
			if step.ID != mode+"-installer" {
				continue
			}
			found = true
			condition := publicCondition
			command := "tools/go run ./tools/gen/installci --dry-run --release dist/release --cosign bin/cosign"
			if mode == "private" {
				condition = "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}"
				command += " --key release/cosign.pub"
			}
			if step.If != condition || strings.TrimSpace(step.Run) != command {
				t.Errorf("%s installer does not use the constrained verification command and mode guard", mode)
			}
		}
		if !found {
			t.Errorf("missing %s installer", mode)
		}
	}
}
