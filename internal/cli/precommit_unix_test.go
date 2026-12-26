// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"errors"
	"os"
	"testing"
)

// TestPrecommitCandidateReplacedByLink: a staged file replaced by a symbolic link in
// the working tree is judged by what the commit records. Unix only: creating a link
// needs a privilege on Windows, and a test built for every OS must pass on every OS
// (the Windows and Linux passed lists are compared).
func TestPrecommitCandidateReplacedByLink(t *testing.T) {
	precommitCandidateChange(t, buildBinary(t), "replaced by link", func(name string) error {
		return errors.Join(os.Remove(name), os.Symlink("clean.json", name))
	})
}
