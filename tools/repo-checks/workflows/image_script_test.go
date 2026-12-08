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

// The docker double answers the three lookups of the publication loop: the digest of a tag in the
// registry, the digests of the pushed local image, and the manifests of an index read by digest.
// MOVED makes the registry tag name another image than the one pushed; EXTRA adds an unsigned
// manifest to the index.
const dockerDouble = `printf 'docker %s\n' "$*" >> "$TRACE"
case "$1" in login) cat >/dev/null ;; esac
digest() {
 case "$1" in
  *secruna-ci:*-amd64) n=4 ;; *secruna-ci:*-arm64) n=5 ;; *secruna-ci:*) n=6 ;;
  *secruna:*-amd64) n=1 ;; *secruna:*-arm64) n=2 ;; *secruna:*) n=3 ;;
  *) exit 2 ;;
 esac
 printf 'sha256:%064d\n' "$n"
}
if [ "${1:-} ${2:-}" = 'image inspect' ]; then
 d=$(digest "$3")
 if [ "$MOVED" = yes ]; then d=sha256:$(printf '%064d' 7); fi
 printf '%s@%s\n' "${3%:*}" "$d"
fi
if [ "${1:-} ${2:-} ${3:-}" = 'buildx imagetools inspect' ]; then
 case "$4" in
  *secruna-ci@sha256:*) a=4 b=5 ;;
  *secruna@sha256:*) a=1 b=2 ;;
  *) digest "$4"; exit 0 ;;
 esac
 extra=
 if [ "$EXTRA" = yes ]; then extra=$(printf ',{"digest":"sha256:%064d"}' 8); fi
 printf '{"manifests":[{"digest":"sha256:%064d"},{"digest":"sha256:%064d"}%s]}\n' "$a" "$b" "$extra"
fi
`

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
	for _, tc := range []struct {
		name, failSign, moved, extra string
		ok                           bool
	}{
		{"publishes", "no", "no", "no", true},
		{"signing fails", "yes", "no", "no", false},
		{"tag moved after the push", "no", "yes", "no", false},
		{"index lists an unsigned manifest", "no", "no", "yes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, path := range []string{"bin", "dist/release"} {
				if err := os.MkdirAll(filepath.Join(dir, path), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			scripts := map[string]string{
				"docker": dockerDouble,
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
			cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "TRACE=" + filepath.Join(dir, "trace"), "FAIL_SIGN=" + tc.failSign, "MOVED=" + tc.moved, "EXTRA=" + tc.extra, "GH_TOKEN={{secret:fixture:1}}", "REGISTRY_USER=acme", "GITHUB_REF_NAME=v1.2.3", "GITHUB_REF=refs/tags/v1.2.3", "GITHUB_REPOSITORY=acme/app"}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v output=%s", err, out)
			}
			log, err := os.ReadFile(filepath.Join(dir, "trace"))
			if err != nil {
				t.Fatal(err)
			}
			trace := string(log)
			switch tc.name {
			case "signing fails":
				if strings.Contains(trace, "imagetools create") || strings.Count(trace, "docker push ") != 1 {
					t.Fatal("continued publication after signing failure")
				}
				return
			case "tag moved after the push":
				if strings.Contains(trace, "cosign ") || strings.Contains(trace, "syft ") {
					t.Fatalf("signed or scanned a digest this run did not push:\n%s", trace)
				}
				return
			case "index lists an unsigned manifest":
				if strings.Contains(trace, "cosign sign --yes ghcr.io/secruna/secruna@sha256:"+strings.Repeat("0", 63)+"3") {
					t.Fatalf("signed an index that lists an unsigned manifest:\n%s", trace)
				}
				return
			}
			if strings.Count(trace, "cosign sign --yes ") != 6 || strings.Count(trace, "cosign attest --yes ") != 8 {
				t.Fatalf("unexpected signing coverage:\n%s", trace)
			}
			if !strings.Contains(trace, `--certificate-identity-regexp ^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$ --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref refs/tags/v1.2.3 `) ||
				strings.Contains(trace, "/workflows/release.yml@") {
				t.Fatalf("verification does not use the published identity:\n%s", trace)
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
				data, err := os.ReadFile(filepath.Join(dir, "dist/release", image+".ref"))
				if err != nil {
					t.Fatal(err)
				}
				if index := strings.TrimSpace(string(data)); !strings.Contains(trace, "cosign sign --yes "+index+"\n") {
					t.Errorf("recorded index %s is not the signed one", index)
				}
			}
			if strings.Count(string(out), "multi-architecture:") != 2 {
				t.Fatalf("missing release-note digests: %s", out)
			}
		})
	}
}
