// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// absentPin is a system pin path without a file, so that a test never reads the pin of the host that runs it.
func absentPin(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "control.yaml")
}

func TestPostEnrolmentValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		origin string
		edit   func(*TokenEnrolmentRequest)
	}{
		{"http", "http://example.com", nil},
		{"credentials", "https://alice@example.com", nil},
		{"path", "https://example.com/other", nil},
		{"query", "https://example.com?x=1", nil},
		{"empty query", "https://example.com?", nil},
		{"fragment", "https://example.com#x", nil},
		{"empty fragment", "https://example.com#", nil},
		{"missing origin", "", nil},
		{"key storage", "https://example.com", func(r *TokenEnrolmentRequest) { r.KeyStorage = "unknown" }},
		{"os", "https://example.com", func(r *TokenEnrolmentRequest) { r.OS = "unknown" }},
		{"os version", "https://example.com", func(r *TokenEnrolmentRequest) { r.OSVersion = "" }},
		{"os version control", "https://example.com", func(r *TokenEnrolmentRequest) { r.OSVersion = "1\n" }},
		{"arch", "https://example.com", func(r *TokenEnrolmentRequest) { r.Arch = strings.Repeat("a", 33) }},
		{"version", "https://example.com", func(r *TokenEnrolmentRequest) { r.Version = "dev" }},
		{"label", "https://example.com", func(r *TokenEnrolmentRequest) { r.Label = "" }},
		{"client", "https://example.com", func(r *TokenEnrolmentRequest) { r.Clients = []LoginClient{{Client: "cursor"}} }},
		{"too many clients", "https://example.com", func(r *TokenEnrolmentRequest) { r.Clients = make([]LoginClient, 17) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := TokenEnrolmentRequest{ClientID: "secruna-cli", KeyAlg: "ed25519", KeyStorage: "os_keychain", Label: "laptop", OS: "linux", OSVersion: "1", Arch: "amd64", Version: "0.1.0"}
			if tc.edit != nil {
				tc.edit(&body)
			}
			calls := 0
			transport := handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				_, _ = io.WriteString(w, `{}`)
			})}
			_, _, err := postEnrolment(t.Context(), transport, tc.origin, body, absentPin(t))
			if err == nil || calls != 0 {
				t.Fatalf("err=%v, requests=%d; want refusal before network", err, calls)
			}
		})
	}
}

func TestPostEnrolmentEndpoint(t *testing.T) {
	calls := 0
	transport := handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://example.com/v1/device-auth/token" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Location", "https://other.example.com")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, `{}`)
	})}
	body := TokenEnrolmentRequest{ClientID: "secruna-cli", KeyAlg: "ed25519", KeyStorage: "os_keychain", Label: "laptop", OS: "linux", OSVersion: "1", Arch: "amd64", Version: "0.1.0"}
	_, status, err := postEnrolment(t.Context(), transport, "https://example.com", body, absentPin(t))
	if err != nil || status != http.StatusTemporaryRedirect || calls != 1 {
		t.Fatalf("err=%v, status=%d, requests=%d", err, status, calls)
	}
}
