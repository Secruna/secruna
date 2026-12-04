// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
)

// GuardPauseOptions exposes the options of guardPause to the external tests.
type GuardPauseOptions = guardPauseOptions

// GuardExceptOptions exposes the options of the except commands to the external tests.
type GuardExceptOptions = guardExceptOptions

// GuardPause exposes guardPause with an injected caller and store.
func GuardPause(ctx context.Context, opts GuardPauseOptions, caller tty.Inputs, store state.PauseStore, stdout, stderr io.Writer) int {
	return guardPause(ctx, opts, caller, store, stdout, stderr)
}

// PauseEvents exposes pauseEvents.
func PauseEvents(home, version string, now func() time.Time) state.PauseEventFunc {
	return pauseEvents(home, version, now)
}

// GuardExceptAdd exposes guardExceptAdd.
func GuardExceptAdd(ctx context.Context, opts GuardExceptOptions, caller tty.Inputs, store state.ExceptionStore, stdout, stderr io.Writer) int {
	return guardExceptAdd(ctx, opts, caller, store, stdout, stderr)
}

// GuardExceptList exposes guardExceptList.
func GuardExceptList(ctx context.Context, opts GuardExceptOptions, store state.ExceptionStore, stdout, stderr io.Writer) int {
	return guardExceptList(ctx, opts, store, stdout, stderr)
}

// GuardExceptRemove exposes guardExceptRemove.
func GuardExceptRemove(ctx context.Context, id string, opts GuardExceptOptions, caller tty.Inputs, store state.ExceptionStore, stdout, stderr io.Writer) int {
	return guardExceptRemove(ctx, id, opts, caller, store, stdout, stderr)
}

// RunGuardCommand runs the pause or except command as the binary builds it, with the given
// standard input and arguments (the first names the command), and returns its exit code.
func RunGuardCommand(ctx context.Context, stdin *os.File, args []string, stdout, stderr io.Writer) int {
	code := ExitOK
	build := newGuardPause
	if args[0] == "except" {
		build = newGuardExcept
	}
	cmd := build(ctx, stdin, stdout, stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs(args[1:])
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return ExitUsage
	}
	return code
}

// ExceptionEvents exposes exceptionEvents.
func ExceptionEvents(home, version string, now func() time.Time) state.ExceptionEventFunc {
	return exceptionEvents(home, version, now)
}
