// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"time"
)

// GuardWithin is Guard with an injected wall-time budget, so that a test can
// let the budget end without waiting on the clock.
func GuardWithin[T any](ctx context.Context, budget time.Duration, in Input, parser func(context.Context, Input) (*T, []Diagnostic)) (*T, []Diagnostic) {
	return guardWithin(ctx, budget, in, parser)
}
