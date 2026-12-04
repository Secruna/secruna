// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"

	"github.com/spf13/cobra"
)

// GuardInitOptions exposes the options of guardInit to the external tests.
type GuardInitOptions = guardInitOptions

// GuardValidateOptions exposes the options of guardValidate to the external tests.
type GuardValidateOptions = guardValidateOptions

// GuardInit exposes guardInit with injected options.
func GuardInit(ctx context.Context, opts GuardInitOptions, stdout, stderr io.Writer) int {
	return guardInit(ctx, opts, stdout, stderr)
}

// GuardValidate exposes guardValidate (guard validate, and guard test with TestsOnly).
func GuardValidate(ctx context.Context, opts GuardValidateOptions, stdout, stderr io.Writer) int {
	return guardValidate(ctx, opts, stdout, stderr)
}

// RunGuardAuthoring runs guard init, validate or test as the binary builds it (the first
// argument names the command) and returns its exit code.
func RunGuardAuthoring(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	code := ExitOK
	var cmd *cobra.Command
	switch args[0] {
	case "init":
		cmd = newGuardInit(ctx, nil, stdout, stderr, &code)
	default:
		cmd = newGuardValidate(ctx, stdout, stderr, Build{Version: "0.0.0-test"}, &code, args[0] == "test")
	}
	cmd.SetArgs(args[1:])
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.ExecuteContext(ctx); err != nil {
		return ExitUsage
	}
	return code
}
