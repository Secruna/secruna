// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"

	"github.com/secruna/secruna/internal/guard/apply"
)

// RunGuardRemove runs the remove command as the binary builds it with the given arguments and returns its exit code.
func RunGuardRemove(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	code := ExitOK
	cmd := newGuardRemove(ctx, stdout, stderr, Build{}, &code)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return ExitUsage
	}
	return code
}

// ConfigRoots returns the expected configuration roots of a project or system install.
func ConfigRoots(in apply.Install) []string { return configRoots(nil, in) }
