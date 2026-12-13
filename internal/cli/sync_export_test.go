// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"time"
)

// WithSyncTransport gives secruna sync a clock, a device key and a transport for tests outside the package.
func WithSyncTransport(ctx context.Context, now func() time.Time, key ed25519.PrivateKey, rt http.RoundTripper) context.Context {
	return withSyncDeps(ctx, syncDeps{
		now: now, jitter: func() float64 { return 0 }, transport: rt,
		key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil },
	})
}
