// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/secruna/secruna/internal/platform/tty"
)

// WithCaller returns ctx carrying caller and root in place of the inputs of the caller check of
// this process and its effective user, for guard apply and guard remove.
func WithCaller(ctx context.Context, caller tty.Inputs, root bool) context.Context {
	return withCaller(ctx, caller, root)
}
