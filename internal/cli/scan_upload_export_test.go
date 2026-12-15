// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"time"
)

// WithUploadTransport gives the upload of secruna scan a clock, a device key and a transport for tests outside the
// package.
func WithUploadTransport(ctx context.Context, now func() time.Time, key ed25519.PrivateKey, rt http.RoundTripper) context.Context {
	return withUploadDeps(ctx, uploadDeps{
		now: now, rand: bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)), transport: rt, timeout: time.Second,
		key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil },
	})
}
