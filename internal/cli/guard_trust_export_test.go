// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
)

// TrustEvents exposes the production trust event writer with injected time and IDs.
func TrustEvents(home string, now func() time.Time) state.TrustEventFunc {
	ids := 0
	return trustEventsWithID(home, "0.0.0-test", now, func() string {
		ids++
		return fmt.Sprintf("evt_%026d", ids)
	})
}

// HeldDevice exposes the Guard home and the version of heldExplainFixture: an enrolled device that
// holds the signed bundle vector bundleID.
func HeldDevice(t *testing.T, bundleID string) (home, version string) {
	t.Helper()
	dev := heldExplainFixture(t, bundleID).dev
	return dev.Home, dev.Version
}

// GuardTrustOptions exposes the options of guardTrust to the external tests.
type GuardTrustOptions = guardTrustOptions

// GuardTrust exposes guardTrust to the external tests with an injected caller and store.
func GuardTrust(ctx context.Context, opts GuardTrustOptions, caller tty.Inputs, store state.TrustStore, stdout, stderr io.Writer) int {
	return guardTrust(ctx, opts, caller, store, stdout, stderr)
}

// RunGuardTrust runs the trust command as the binary builds it, with the given standard input
// and arguments, and returns its exit code.
func RunGuardTrust(ctx context.Context, stdin *os.File, args []string, stdout, stderr io.Writer) int {
	code := ExitOK
	cmd := newGuardTrust(ctx, stdin, stdout, stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return ExitUsage
	}
	return code
}
