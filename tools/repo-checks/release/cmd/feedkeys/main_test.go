// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"

	"github.com/secruna/secruna/pkg/sign/keysets"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// The command never passes without a release date, and a build without the tag testkeys embeds no key set yet,
// so it cannot run there either: exit code 2, never 0. The gate itself is tested with
// fixtures in package release.
func TestCommandFailsClosed(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), nil, &stdout, &stderr); code != kit.ExitCannotRun {
		t.Errorf("run() without -date = %d, want %d", code, kit.ExitCannotRun)
	}

	code := run(t.Context(), []string{"-date", "2026-12-01"}, &stdout, &stderr)
	if keysets.FeedKeySet() == "" && code != kit.ExitCannotRun {
		t.Errorf("run() without an embedded key set = %d, want %d", code, kit.ExitCannotRun)
	}
}
