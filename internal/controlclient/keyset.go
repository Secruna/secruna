// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/sign"
)

// KeySetPath is the documented location of the public audit key set on a Control origin.
const KeySetPath = "/.well-known/secruna-keyset.json"

// keySetTimeout bounds the one request of FetchKeySet.
const keySetTimeout = 15 * time.Second

// FetchKeySet downloads the text of the public audit key set of an HTTPS Control origin with one unauthenticated
// GET of KeySetPath: no redirect is followed, the answer must have status 200 and at most sign.MaxKeySetBytes
// bytes, and it must arrive within 15 seconds and before ctx ends; a later end of the body is refused, because a
// server that sees the connection close can end a cut-off answer without an error. A nil transport is the default
// transport, which honours HTTPS_PROXY. The text is not parsed and not trusted here; the errors are fixed texts.
func FetchKeySet(ctx context.Context, transport RoundTripper, origin string) ([]byte, error) {
	if !strings.HasPrefix(origin, "https://") {
		return nil, errors.New("controlclient: the key set is fetched over HTTPS only")
	}

	ctx, cancel := context.WithTimeout(ctx, keySetTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+KeySetPath, nil)
	if err != nil {
		return nil, errors.New("controlclient: invalid key set request")
	}

	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("controlclient: key set transport failed")
	}

	raw, err := io.ReadAll(io.LimitReader(res.Body, sign.MaxKeySetBytes+1))
	closeErr := res.Body.Close()

	if err != nil || closeErr != nil || ctx.Err() != nil || res.StatusCode != http.StatusOK || len(raw) > sign.MaxKeySetBytes {
		return nil, errors.New("controlclient: invalid key set response")
	}

	return raw, nil
}
