//go:build integration

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSnapshotRehearsal runs rehearse.sh for all four systems with the pinned bin/cosign and
// throw-away keys: the real generator renders the trees, and every signature is made and verified.
// Docker, syft, Node packaging, the CircleCI CLI and the container harnesses are doubles, so no
// image is built or executed here.
func TestSnapshotRehearsal(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	cosign := filepath.Join(root, "bin/cosign")
	if _, err := os.Stat(cosign); err != nil {
		t.Fatal("pinned bin/cosign is required for the snapshot rehearsal test")
	}
	work, stubs, release := t.TempDir(), t.TempDir(), t.TempDir()
	const (
		saved = "#!/bin/sh\nprev=; for a; do case \"$prev\" in --output) printf 'acme\\n' > \"${a#*=}\";; esac; prev=$a; done\n"
		ok    = "#!/bin/sh\nexit 0\n"
	)
	for path, text := range map[string]string{
		filepath.Join(stubs, "docker"):                                       saved + "case \"$*\" in 'image inspect --format '*) printf '%s\\n' \"${prev##*-}\";; esac\n",
		filepath.Join(stubs, "node"):                                         "#!/bin/sh\nmkdir \"$2\"\n",
		filepath.Join(stubs, "corepack"):                                     "#!/bin/sh\nmkdir -p node_modules/.bin\ncp \"$TEST_TFX\" node_modules/.bin/tfx\n",
		filepath.Join(stubs, "tfx"):                                          "#!/bin/sh\nfor a; do :; done\nprintf 'acme\\n' > \"$a\"\n",
		filepath.Join(work, "bin/syft"):                                      saved,
		filepath.Join(work, "tools/go"):                                      "#!/bin/sh\ncd \"$TEST_ROOT\" && exec tools/go \"$@\"\n",
		filepath.Join(work, "integrations/circleci-orb/tool.sh"):             "#!/bin/sh\ncat \"$2/../orb.yml\"\n",
		filepath.Join(work, "integrations/ci/test/gitlab_component_test.sh"): ok,
		filepath.Join(work, "integrations/ci/test/circleci_orb_test.sh"):     ok,
		filepath.Join(work, "integrations/ci/test/bitbucket_pipe_test.sh"):   ok,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, path, []byte(text))
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"bin/cosign": cosign, "tools/gen": filepath.Join(root, "tools/gen")} {
		if err := os.Symlink(target, filepath.Join(work, link)); err != nil {
			t.Fatal(err)
		}
	}
	archives := "for target in darwin_amd64.tar.gz darwin_arm64.tar.gz linux_amd64.tar.gz linux_arm64.tar.gz windows_amd64.zip; do printf 'acme %s\\n' \"$target\" > \"secruna_0.2.0_$target\"; done; sha256sum secruna_* > checksums.txt"
	prepare := exec.CommandContext(t.Context(), "bash", "-euc", archives)
	prepare.Dir = release
	if out, err := prepare.CombinedOutput(); err != nil {
		t.Fatalf("prepare archives: %v: %s", err, out)
	}
	tree := filepath.Join(t.TempDir(), "trees")
	image := "ghcr.io/secruna/secruna-ci@sha256:" + strings.Repeat("b", 64)
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "tools/gen/ciwrappers/rehearse.sh"), release, "v0.2.0", image, tree)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"), "TEST_ROOT="+root, "TEST_TFX="+filepath.Join(stubs, "tfx"))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasSuffix(string(out), "SNAPSHOT REHEARSAL ONLY: four packages; no publication\n") {
		t.Fatalf("rehearsal: %v\n%s", err, out)
	}
	// Four package indexes (one per system) and two pipe archives; not counted:
	// the two release payloads, which the generator verifies without printing.
	if got := strings.Count(string(out), "Verified OK"); got != 6 {
		t.Errorf("%d verified package signatures, want 6:\n%s", got, out)
	}
	for _, name := range []string{"SNAPSHOT-ONLY.txt", "gitlab.tar.gz", "azure.vsix", "orb.yml", "pipe.yml", "pipe-amd64.tar", "pipe-arm64.tar", "packages.sig"} {
		if _, err := os.Stat(filepath.Join(tree, "packages", name)); err != nil {
			t.Errorf("missing package: %v", err)
		}
	}
	if keys, err := filepath.Glob(filepath.Join(tree, "*.key")); err != nil || len(keys) != 0 {
		t.Errorf("rehearsal keys left in the tree: %v %v", keys, err)
	}
}
