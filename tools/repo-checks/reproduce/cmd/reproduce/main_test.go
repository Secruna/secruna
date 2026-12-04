// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

// The command without a subcommand cannot run: exit code 2, never 0. The
// subcommands are tested in package reproduce.
func TestCommandFailsClosed(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := reproduce.Main(t.Context(), nil, &stdout, &stderr); code != kit.ExitCannotRun {
		t.Errorf("Main() without a subcommand = %d, want %d", code, kit.ExitCannotRun)
	}
}
