// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package action

import (
	"path/filepath"
	"syscall"
	"testing"
)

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
