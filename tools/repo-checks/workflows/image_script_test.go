// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Execute the actual publication loop with local tool doubles, without a
// registry, credentials, clock, signing keys or transparency service.
func TestImagePublicationScript(t *testing.T) {
	script := ""
	for _, step := range releaseModeWorkflow(t).Jobs["release"].Steps {
		if step.ID == "publish-images" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing image publication script")
	}
	for _, fail := range []string{"no", "yes"} {
		t.Run("fail signing="+fail, func(t *testing.T) {
			dir := t.TempDir()
			for _, path := range []string{"bin", "dist/release"} {
				if err := os.MkdirAll(filepath.Join(dir, path), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			scripts := map[string]string{
				"docker": `printf 'docker %s\n' "$*" >> "$TRACE"
case "$1" in login) cat >/dev/null ;; esac
if [ "${1:-} ${2:-} ${3:-}" = 'buildx imagetools inspect' ]; then
 case "$4" in
  *secruna-ci:*-amd64) n=4 ;; *secruna-ci:*-arm64) n=5 ;; *secruna-ci:*) n=6 ;;
  *secruna:*-amd64) n=1 ;; *secruna:*-arm64) n=2 ;; *secruna:*) n=3 ;;
  *) exit 2 ;;
 esac
 printf 'sha256:%064d\n' "$n"
fi
`,
				"syft": `printf 'syft %s\n' "$*" >> "$TRACE"
printf '{"spdxVersion":"SPDX-2.3"}\n' > "${4#spdx-json=}"
`,
				"cosign": `printf 'cosign %s\n' "$*" >> "$TRACE"
if [ "$FAIL_SIGN" = yes ] && [ "$1" = sign ]; then exit 1; fi
`,
			}
			for name, body := range scripts {
				if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "TRACE=" + filepath.Join(dir, "trace"), "FAIL_SIGN=" + fail, "GH_TOKEN={{secret:fixture:1}}", "REGISTRY_USER=acme", "GITHUB_REF_NAME=v1.2.3", "GITHUB_REF=refs/tags/v1.2.3", "GITHUB_REPOSITORY=acme/app"}
			out, err := cmd.CombinedOutput()
			if (err != nil) != (fail == "yes") {
				t.Fatalf("err=%v output=%s", err, out)
			}
			log, err := os.ReadFile(filepath.Join(dir, "trace"))
			if err != nil {
				t.Fatal(err)
			}
			trace := string(log)
			if fail == "yes" {
				if strings.Contains(trace, "imagetools create") || strings.Count(trace, "docker push ") != 1 {
					t.Fatal("continued publication after signing failure")
				}
				return
			}
			if strings.Count(trace, "cosign sign --yes ") != 6 || strings.Count(trace, "cosign attest --yes ") != 8 {
				t.Fatalf("unexpected signing coverage:\n%s", trace)
			}
			for _, image := range []string{"secruna", "secruna-ci"} {
				for _, arch := range []string{"amd64", "arm64"} {
					data, err := os.ReadFile(filepath.Join(dir, "dist/release", image+"-"+arch+".ref"))
					if err != nil {
						t.Fatal(err)
					}
					ref := strings.TrimSpace(string(data))
					if !strings.Contains(trace, "cosign sign --yes "+ref+"\n") || !strings.Contains(trace, "--predicate dist/release/"+image+"-"+arch+".spdx.json "+ref+"\n") {
						t.Errorf("unprotected %s", ref)
					}
				}
			}
			if strings.Count(string(out), "multi-architecture:") != 2 {
				t.Fatalf("missing release-note digests: %s", out)
			}
		})
	}
}
