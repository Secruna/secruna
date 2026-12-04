// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"os/exec"
)

// GoListCommand exposes the command line of the lookup GoList, so that it is
// tested without the network.
func GoListCommand(ctx context.Context, module Module) (*exec.Cmd, error) {
	return goListCommand(ctx, module)
}

// ParseGoList exposes the parsing of the answer of GoList.
func ParseGoList(out []byte) (Info, error) {
	return parseGoList(out)
}
