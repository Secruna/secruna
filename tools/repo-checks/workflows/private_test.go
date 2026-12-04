// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

const publicCondition = "${{ vars.RELEASE_MODE == 'public' }}"

func TestPrivateModeRefusesPublicSteps(t *testing.T) {
	for _, operation := range []string{
		"npm publish dist/npm", "gh api repos/acme/homebrew-tap/contents/cask.rb",
		"docker push ghcr.io/acme/app", `docker push "$IMAGE"`, "cosign sign-blob checksums.txt",
		"cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt",
		"gh attestation verify archive", "curl https://rekor.sigstore.dev",
		"go run ./tools/gen/actionmirror", "plugin publish",
	} {
		for _, condition := range []string{"", "${{ vars.RELEASE_MODE != 'private' }}", publicCondition + " || true", strings.TrimSuffix(publicCondition, " }}"), publicCondition} {
			content := goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: operation\n        if: " + condition + "\n        run: " + operation + "\n"
			refused := false
			for _, v := range workflows.Check("release.yml", content, nil) {
				refused = refused || strings.HasPrefix(v.Rule, "W13 ")
			}
			if refused != (condition != publicCondition) {
				t.Errorf("operation %q condition %q: refused=%v", operation, condition, refused)
			}
		}
	}
}

func TestPrivateModeRefusesTrustAnchorWritesAndGeneratedReleaseKeys(t *testing.T) {
	for _, command := range []string{
		"cosign generate-key-pair", "cp /tmp/cosign.pub release/cosign.pub",
		"echo data > release/cosign.pub", "tee release/cosign.pub", "cosign generate-key-pair --output-key-prefix release/cosign",
		"cosign sign-blob --key /tmp/cosign.key --tlog-upload=false checksums.txt",
		"cosign verify-blob --key /tmp/cosign.pub --insecure-ignore-tlog=true checksums.txt",
	} {
		content := goodRelease + "  extra:\n    if: " + publicCondition + "\n    steps:\n      - run: " + command + "\n"
		refused := false
		for _, v := range workflows.Check("release.yml", content, nil) {
			refused = refused || strings.HasPrefix(v.Rule, "W13 ")
		}
		if !refused {
			t.Errorf("accepted %q", command)
		}
	}
}

type (
	modeWorkflow struct {
		Jobs map[string]modeJob `yaml:"jobs"`
	}
	modeJob struct {
		If          string `yaml:"if"`
		Environment string `yaml:"environment"`
		Steps       []struct {
			Name, ID, Run, If string
			Env               map[string]string
		} `yaml:"steps"`
	}
)

func releaseModeWorkflow(t *testing.T) modeWorkflow {
	t.Helper()
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var w modeWorkflow
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestPrivateReleasePaths(t *testing.T) {
	w := releaseModeWorkflow(t)
	for _, id := range []string{"npm-publish", "cask-publish", "action-mirror"} {
		if w.Jobs[id].If != publicCondition {
			t.Errorf("%s is not public-only", id)
		}
	}
	dry, ok := w.Jobs["private-self-test"]
	if !ok || dry.Environment != "" {
		t.Fatal("missing isolated private-self-test")
	}
	for _, id := range []string{"private-preflight", "private-sign", "private-verify", "private-draft"} {
		found := false
		for _, step := range w.Jobs["release"].Steps {
			if step.ID == id {
				found = true
				if step.If != "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}" {
					t.Errorf("%s not private-only", id)
				}
			}
		}
		if !found {
			t.Errorf("missing %s", id)
		}
	}
}

func TestReleaseModeRejectsUnknownValues(t *testing.T) {
	w := releaseModeWorkflow(t)
	script := ""
	for _, step := range w.Jobs["tag"].Steps {
		if step.ID == "mode" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing release mode validation")
	}
	for _, mode := range []string{"", "private", "public", "unknown", "PUBLIC"} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
		cmd.Env = []string{"RELEASE_MODE=" + mode}
		err := cmd.Run()
		if (err == nil) != (mode == "" || mode == "private" || mode == "public") {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
}

func TestPrivatePrerequisitesFailClosed(t *testing.T) {
	w := releaseModeWorkflow(t)
	for _, step := range w.Jobs["release"].Steps {
		if step.ID != "private-preflight" {
			continue
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", step.Run)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "public key is missing") {
			t.Fatalf("missing public key: err=%v output=%s", err, out)
		}
		// Exercise every missing-secret case without creating any key material.
		script := strings.Replace(step.Run, "if [ ! -s release/cosign.pub ]; then", "if false; then", 1)
		for missing := range step.Env {
			cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			for name := range step.Env {
				if name != missing {
					cmd.Env = append(cmd.Env, name+"={{secret:fixture:1}}")
				}
			}
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "secret "+missing+" ") {
				t.Errorf("missing %s: err=%v output=%s", missing, err, out)
			}
		}
		return
	}
	t.Fatal("missing private preflight")
}

func TestRemovingEveryPublicGuardIsRefused(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	guard := "if: " + publicCondition
	for offset := 0; ; {
		next := strings.Index(text[offset:], guard)
		if next < 0 {
			break
		}
		start := offset + next
		broken := text[:start] + "if: success()" + text[start+len(guard):]
		refused := false
		for _, v := range workflows.Check("release.yml", broken, nil) {
			refused = refused || strings.HasPrefix(v.Rule, "W13 ")
		}
		// The public preflight and draft are guarded for mode selection, not public egress.
		suffix := text[start:]
		modeOnly := strings.HasPrefix(suffix, guard+"\n        env:\n          MACOS_SIGN_P12:") || strings.HasPrefix(suffix, guard+"\n        env:\n          GH_TOKEN:")
		if !refused && !modeOnly {
			t.Errorf("removed public guard at byte %d was accepted", start)
		}
		offset = start + len(guard)
	}
}
