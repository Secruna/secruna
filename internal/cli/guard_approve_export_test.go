// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/platform/tty"
)

// GuardApprove exposes guardApprove to the external tests with an injected caller and store.
func GuardApprove(ctx context.Context, did string, caller tty.Inputs, store grants.Store, stdout, stderr io.Writer) int {
	return guardApprove(ctx, did, caller, store, stdout, stderr)
}

// GrantEvents exposes grantEvents to the external tests.
func GrantEvents(home, version string, now func() time.Time) grants.EventFunc {
	return grantEvents(home, version, now)
}

// RunGuardApprove runs the approve command as the binary builds it, with the given standard
// input and arguments, and returns its exit code.
func RunGuardApprove(ctx context.Context, stdin *os.File, args []string, stdout, stderr io.Writer) int {
	code := ExitOK
	cmd := newGuardApprove(ctx, stdin, stdout, stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return ExitUsage
	}
	return code
}
