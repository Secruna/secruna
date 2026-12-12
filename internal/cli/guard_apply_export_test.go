// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/secruna/secruna/internal/guard/apply"
)

// WithSystem returns ctx carrying the identity and the file-system root prefix that guard apply --scope system uses
// in place of this process's identity and the real system directories.
func WithSystem(ctx context.Context, id apply.Identity, root string) context.Context {
	return withSystem(ctx, id, root)
}
