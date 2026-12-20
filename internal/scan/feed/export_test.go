// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import (
	"context"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// LoadWith exposes load to the external tests with the key set and the embedded feed injected.
func LoadWith(ctx context.Context, keys func() (*sign.FeedKeys, error), embedded []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	return load(ctx, keys, embedded, home, today)
}
