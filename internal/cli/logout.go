// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/secruna/secruna/internal/managed"
)

// logoutDeps are the managed configuration, the person at the terminal and the logout itself.
type logoutDeps struct {
	managed  func(context.Context) managed.Result
	terminal func(context.Context, io.Writer, io.Writer) (io.ReadWriteCloser, error)
	logout   func(context.Context, string) error
}

// runLogoutWith is secruna logout. A trusted managed configuration with allow_logout false refuses with exit 2 before
// anything is asked or changed; with allow_logout absent or true the logout runs and the person is told that the
// organisation's Admins are notified (Control notifies them of the logout of a managed device). An untrusted managed
// configuration is ignored.
func runLogoutWith(ctx context.Context, home string, out, errOut io.Writer, d logoutDeps) int {
	m := d.managed(ctx)
	trusted := m.State == managed.StateTrusted
	if trusted && !m.Config.LogoutAllowed() {
		_, _ = fmt.Fprintln(errOut, "secruna logout: this device is managed by your IT department, which does not allow logout; ask your IT department")
		return ExitUsage
	}
	term, err := d.terminal(ctx, out, errOut)
	if err != nil {
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	if err = d.logout(ctx, home); err != nil {
		return loginFailure(errOut)
	}
	_, _ = fmt.Fprintln(out, "Logged out.")
	if trusted {
		_, _ = fmt.Fprintln(out, "This device is managed by your IT department: your organisation's Admins are notified of the logout.")
	}
	return ExitOK
}
