// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package action

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestRepoIdentityDanglingDotGit: a .git link whose target does not exist is no repository, and the
// search goes on above it.
func TestRepoIdentityDanglingDotGit(t *testing.T) {
	outer := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/one.git\n",
		"sub/file":    "",
	})
	if err := os.Symlink(filepath.Join(outer, "nowhere"), filepath.Join(outer, "sub", ".git")); err != nil {
		t.Fatal(err)
	}
	if got, want := repoIdentity(filepath.Join(outer, "sub")), repoIdentity(outer); got != want || got.Root == "" {
		t.Errorf("identity %s, want %s", show(got), show(want))
	}
}

// TestRepoIdentityRefusesAFIFO: a FIFO in the place of a git file is not read, also when it
// appears after the check that precedes the open. An open that waits for a writer hangs here,
// and the test fails on the timeout of the test binary.
func TestRepoIdentityRefusesAFIFO(t *testing.T) {
	dir := fixtureRoot(t)

	fifo := filepath.Join(dir, ".git")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, ok := readRegular(fifo, maxGitFileBytes); ok {
		t.Error("readRegular read a FIFO")
	}

	if got, want := RepoIdentity(dir), (Repo{Remote: RemoteLocal, Root: slashedRoot(dir)}); got != want {
		t.Errorf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
	}
}
