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

// UpdateInUseWith exposes the composition of UpdateInUse with the embedded keys (o.Keys), the home and the
// transport injected.
func UpdateInUseWith(ctx context.Context, o UpdateOptions) (UpdateResult, error) {
	return updateInUse(ctx, o)
}

// LoadInUseWith exposes the composition of LoadInUse with the embedded keys and the embedded feed injected.
func LoadInUseWith(ctx context.Context, keys func() (*sign.FeedKeys, error), embedded []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	return loadInUse(ctx, keys, embedded, home, today)
}
