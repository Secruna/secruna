// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"
)

func signRequest(r *http.Request, body []byte, id string, key ed25519.PrivateKey, at time.Time) string {
	params := fmt.Sprintf(`("@method" "@target-uri" "content-digest");created=%d;keyid="%s";alg="ed25519"`, at.Unix(), id)
	return applySignature(r, body, key, params)
}

func applySignature(r *http.Request, body []byte, key ed25519.PrivateKey, params string) string {
	digest := sha256.Sum256(body)
	cd := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	// RequestURI preserves RawPath, RawQuery, query order and percent escapes as sent.
	target := r.URL.Scheme + "://" + r.URL.Host + r.URL.RequestURI()
	base := fmt.Sprintf("\"@method\": %s\n\"@target-uri\": %s\n\"content-digest\": %s\n\"@signature-params\": %s", r.Method, target, cd, params)
	r.Header.Set("Content-Digest", cd)
	r.Header.Set("Signature-Input", "sig1="+params)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
	return base
}
