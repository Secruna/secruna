// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// fakeMake stands in for the recursive $(MAKE) of `make rebuild-local`: it
// logs each call and, for `snapshot`, writes the metadata.json that
// GoReleaser leaves in dist/release. FAKE_FAIL names a target that fails.
const fakeMake = `#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$FAKE_LOG"
case "$1" in
snapshot)
	[ "${FAKE_FAIL:-}" = snapshot ] && exit 1
	if [ "${FAKE_NO_METADATA:-}" != 1 ]; then
		mkdir -p dist/release
		printf '{"project_name":"secruna","version":"0.1.0-SNAPSHOT-abc1234"}\n' >dist/release/metadata.json
	fi ;;
release-sums)
	[ "${FAKE_FAIL:-}" = release-sums ] && exit 1
	mkdir -p dist/release
	printf '%s\n' "fixture" >dist/release/checksums-unsigned.txt ;;
reproduce)
	[ "${FAKE_FAIL:-}" = reproduce ] && exit 1
	echo "5/5 identical" ;;
rebuild-negctl)
	[ "${FAKE_FAIL:-}" = rebuild-negctl ] && exit 1 ;;
esac
exit 0
`

// TestMakeRebuildLocalTarget asserts that `make rebuild-local` builds a real
// GoReleaser snapshot, writes checksums-unsigned.txt, rebuilds that snapshot
// in the clean container of `make reproduce`, then runs the negative control,
// in this order, and that any failing step stops the chain with an error.
func TestMakeRebuildLocalTarget(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	copyRepoFile(t, filepath.Join("..", "..", "..", "Makefile"), repo, "Makefile", 0o644)
	writeFile(t, repo, "go.mod", []byte("module example.com/rebuild-local\n\ngo 1.27.0\n\ntoolchain "+repoToolchain(t)+"\n"), 0o644)
	writeFile(t, repo, filepath.Join("integrations", "azure-devops", "package.json"), []byte(`{"packageManager":"pnpm@10.0.0"}`+"\n"), 0o644)

	bin := t.TempDir()
	writeFile(t, bin, "fake-make", []byte(fakeMake), 0o755)

	run := func(t *testing.T, env ...string) (string, []string, error) {
		t.Helper()

		dir := t.TempDir()
		work := filepath.Join(dir, "repo")
		if err := os.CopyFS(work, os.DirFS(repo)); err != nil {
			t.Fatal(err)
		}

		log := filepath.Join(dir, "make.log")
		cmd := exec.CommandContext(t.Context(), "make", "rebuild-local", "GO=true", "MAKE="+filepath.Join(bin, "fake-make"))
		cmd.Dir = work
		cmd.Env = append([]string{
			"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
			"HOME=" + dir,
			"TMPDIR=" + dir,
			"FAKE_LOG=" + log,
		}, env...)

		out, err := cmd.CombinedOutput()

		data, readErr := os.ReadFile(log)
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatal(readErr)
		}

		return string(out), strings.Split(strings.TrimSpace(string(data)), "\n"), err
	}

	t.Run("runs snapshot, sums, container rebuild and negative control in order", func(t *testing.T) {
		t.Parallel()

		out, calls, err := run(t)
		if err != nil {
			t.Fatalf("make rebuild-local: %v\n%s", err, out)
		}

		want := []string{
			"snapshot SNAPSHOT_SKIP=docker",
			"release-sums",
			"reproduce VERSION=0.1.0-SNAPSHOT-abc1234 CHECKSUMS=.cache/rebuild-local.sums",
			"rebuild-negctl WANT=.cache/rebuild-local.sums",
		}
		if diff := cmp.Diff(want, calls); diff != "" {
			t.Errorf("sub-make calls (-want +got):\n%s", diff)
		}

		if !strings.Contains(out, "5/5 identical") {
			t.Errorf("output %q lacks the comparison result 5/5 identical", out)
		}
	})

	for _, step := range []string{"snapshot", "release-sums", "reproduce", "rebuild-negctl"} {
		t.Run("fails when "+step+" fails", func(t *testing.T) {
			t.Parallel()

			out, calls, err := run(t, "FAKE_FAIL="+step)
			if err == nil {
				t.Fatalf("make rebuild-local succeeded although %s failed:\n%s", step, out)
			}

			last := strings.Fields(calls[len(calls)-1])
			if len(last) == 0 || last[0] != step {
				t.Errorf("sub-make calls = %q, want the chain to stop at %s", calls, step)
			}
		})
	}

	t.Run("fails closed without the snapshot version", func(t *testing.T) {
		t.Parallel()

		out, calls, err := run(t, "FAKE_NO_METADATA=1")
		if err == nil {
			t.Fatalf("make rebuild-local succeeded without dist/release/metadata.json:\n%s", out)
		}

		if !strings.Contains(out, "rebuild-local: no snapshot version") {
			t.Errorf("output %q does not say that the snapshot version is missing", out)
		}

		for _, call := range calls {
			if strings.HasPrefix(call, "reproduce") {
				t.Errorf("reproduce ran without a snapshot version: %q", call)
			}
		}
	})
}
