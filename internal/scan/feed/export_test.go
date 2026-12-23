// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import (
	"context"
	"time"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// LoadWith exposes load to the external tests with the key set and the embedded feed injected.
func LoadWith(ctx context.Context, keys func() (*sign.FeedKeys, error), embedded []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	return load(ctx, keys, embedded, home, today)
}

// CheckPublished exposes checkPublished to the external tests.
func CheckPublished(publishedAt string, now time.Time) error { return checkPublished(publishedAt, now) }
