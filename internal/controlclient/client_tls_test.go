// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Rebuild the base independently from the TLS server's received Host and raw
// request target, never from the outbound URL or the client's signing helper.
func verifyReceivedSignature(t *testing.T, r *http.Request) {
	t.Helper()
	if r.TLS == nil || r.RequestURI == "" {
		t.Error("request did not arrive over TLS")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return
	}
	digest := sha256.Sum256(body)
	cd := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if r.Header.Get("Content-Digest") != cd {
		t.Error("received body digest differs")
	}
	params := strings.TrimPrefix(r.Header.Get("Signature-Input"), "sig1=")
	base := fmt.Sprintf("\"@method\": %s\n\"@target-uri\": https://%s%s\n\"content-digest\": %s\n\"@signature-params\": %s", r.Method, r.Host, r.RequestURI, cd, params)
	signature := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Signature"), "sig1=:"), ":")
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(testKey().Public().(ed25519.PublicKey), []byte(base), sig) {
		t.Error("signature does not cover the received target and body")
	}
}

func TestSignedTLSRedirect(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		verifyReceivedSignature(t, r)
		if r.RequestURI != "/v1/device/%6dembership?x=%2f&x=%2F&space=a+b" {
			t.Error("raw target changed on the wire")
		}
		w.Header().Set("Location", "/v1/device/bundle")
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(server.Close)
	cfg := config(t)
	cfg.Origin = server.URL
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := c.http.Transport.(*http.Transport)
	t.Cleanup(transport.CloseIdleConnections)
	if transport.DialContext == nil || transport.TLSHandshakeTimeout != 5*time.Second || transport.ResponseHeaderTimeout != 30*time.Second {
		t.Fatal("default transport lost its dial or time limits")
	}
	// Trust only the local test certificate, retaining the production dialer and
	// TLS/header timeouts. Certificate validation uses the injected clock.
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.Time = cfg.Now
	if _, err = c.Send(t.Context(), "GET", "/v1/device/%6dembership?x=%2f&x=%2F&space=a+b", nil, ""); err == nil {
		t.Fatal("redirect accepted")
	}
	if calls.Load() != 1 {
		t.Fatalf("redirect followed: calls=%d", calls.Load())
	}
	cfg.Origin = strings.Replace(server.URL, "https:", "http:", 1)
	if _, err = New(t.Context(), cfg); err == nil {
		t.Fatal("plaintext origin accepted")
	}
}
