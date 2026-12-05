// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func config(t *testing.T) Config {
	t.Helper()
	home := t.TempDir()
	for _, dir := range []string{"control", "state"} {
		if err := os.Mkdir(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "control", "device.json"), []byte(`{"device_id":"dev_00000000000000000000000001","device_label":"acme"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Origin: "https://example.com", Home: home, DeviceID: "dev_00000000000000000000000001", Version: "0.1.0", OS: "linux", Arch: "amd64", Now: func() time.Time { return time.Unix(1795357865, 0).UTC() }, Key: func(context.Context) (ed25519.PrivateKey, error) { return testKey(), nil }}
}

func TestSkewRetryAndRevocation(t *testing.T) {
	var calls atomic.Int32
	var revoked atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		verifyReceivedSignature(t, r)
		if r.Header.Get("User-Agent") != "secruna/0.1.0 (linux; amd64)" {
			t.Error("user agent")
		}
		if !revoked.Load() && call == 1 {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"code":"device.clock_skew","server_time":"2026-11-22T14:32:35Z"}`))
			return
		}
		if !revoked.Load() {
			if !strings.Contains(r.Header.Get("Signature-Input"), "created=1795357955;") {
				t.Error("uncorrected retry")
			}
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"code":"device.revoked"}`))
	})
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	cfg := config(t)
	cfg.Origin = server.URL
	transport := server.Client().Transport.(*http.Transport)
	transport.TLSClientConfig.Time = cfg.Now
	cfg.Transport = transport
	if err := os.WriteFile(filepath.Join(cfg.Home, "state", "sync.json"), []byte(`{"uploaded_through_seq":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Send(t.Context(), "GET", "/v1/device/membership?x=%2f&x=%2F&space=a+b", nil, ""); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls=%d", calls.Load())
	}
	raw, err := os.ReadFile(filepath.Join(cfg.Home, "state", "sync.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Offset int64 `json:"server_time_offset_ms"`
	}
	if err = json.Unmarshal(raw, &state); err != nil || state.Offset != 90000 {
		t.Fatalf("offset: %s %v", raw, err)
	}
	if !strings.Contains(string(raw), `"uploaded_through_seq":7`) {
		t.Fatal("sync state was overwritten")
	}
	c, err = New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	revoked.Store(true)
	if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/device/events", "/v1/device/approvals", "/v1/device/membership"} {
		if _, err = c.Send(t.Context(), "POST", path, nil, ""); !errors.Is(err, ErrRevoked) {
			t.Fatal(err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("sent after revocation: %d", calls.Load())
	}
	raw, err = os.ReadFile(filepath.Join(cfg.Home, "control", "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	var device map[string]any
	if err = json.Unmarshal(raw, &device); err != nil {
		t.Fatal(err)
	}
	if device["revoked_at"] != "2026-11-22T14:32:35Z" || device["device_label"] != "acme" {
		t.Fatalf("device=%s", raw)
	}
	c, err = New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatal("revocation lost on restart")
	}
}

type handlerTransport struct{ handler http.Handler }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestResponseFailures(t *testing.T) {
	for _, tc := range []struct {
		name, body        string
		status, wantCalls int
	}{
		{"repeated skew", `{"code":"device.clock_skew","server_time":"2026-11-22T14:32:35Z"}`, 401, 2},
		{"bad time", `{"code":"device.clock_skew","server_time":"bad"}`, 401, 1},
		{"unknown", `{"code":"unknown"}`, 401, 1},
		{"malformed", `{`, 401, 1},
		{"oversized", strings.Repeat("x", (2<<20)+1), 200, 1},
		{"nested", strings.Repeat("[", 65) + strings.Repeat("]", 65), 401, 1},
		{"redirect", `{}`, 302, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cfg := config(t)
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})}
			c, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); err == nil {
				t.Fatal("failure accepted")
			}
			if calls != tc.wantCalls {
				t.Fatalf("calls=%d", calls)
			}
		})
	}
}

func TestSignedPostsAndRetry(t *testing.T) {
	for _, path := range []string{"/v1/device/events", "/v1/device/approvals"} {
		t.Run(path, func(t *testing.T) {
			cfg := config(t)
			calls := 0
			var original []byte
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				if calls == 1 {
					original = raw
				} else if !bytes.Equal(raw, original) {
					t.Error("retry changed body")
				}
				if r.Header.Get("Idempotency-Key") != "019a8f3e-5c2b-7d41-9a6e-3f0b7c2d1e45" {
					t.Error("idempotency key changed")
				}
				if r.Header.Get("Content-Type") != "application/json; charset=utf-8" {
					t.Error("content type")
				}
				digest := sha256.Sum256(raw)
				cd := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
				if r.Header.Get("Content-Digest") != cd {
					t.Error("body digest")
				}
				base := "\"@method\": POST\n\"@target-uri\": https://example.com" + path + "\n\"content-digest\": " + cd + "\n\"@signature-params\": " + strings.TrimPrefix(r.Header.Get("Signature-Input"), "sig1=")
				signature, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Signature"), "sig1=:"), ":"))
				if err != nil {
					t.Fatal(err)
				}
				if !ed25519.Verify(testKey().Public().(ed25519.PublicKey), []byte(base), signature) {
					t.Error("invalid wire signature")
				}
				if calls == 1 {
					w.WriteHeader(401)
					_, _ = w.Write([]byte(`{"code":"device.clock_skew","server_time":"2026-11-22T14:32:35Z"}`))
					return
				}
				w.WriteHeader(200)
			})}
			c, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var body Request = EventUpload{Records: []UploadEvent{{Detail: "standard"}}}
			if path == "/v1/device/approvals" {
				a := ApprovalUpload{}
				a.Context.Level = "redacted"
				body = a
			}
			if _, err = c.Send(t.Context(), "POST", path, body, "019a8f3e-5c2b-7d41-9a6e-3f0b7c2d1e45"); err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("calls=%d", calls)
			}
		})
	}
}

func TestPersistenceFailuresStopRetryAndRevocation(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		cfg := config(t)
		calls := 0
		name := "state/sync.json"
		status, body := 401, `{"code":"device.clock_skew","server_time":"2026-11-22T14:32:35Z"}`
		if revoked {
			name = "control/device.json"
			status = 403
			body = `{"code":"device.revoked"}`
		}
		cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})}
		c, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Fault injection: the state file becomes a directory after start-up,
		// so the update fails regardless of the user running the test.
		target := filepath.Join(cfg.Home, name)
		if err = os.RemoveAll(target); err != nil {
			t.Fatal(err)
		}
		if err = os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); err == nil {
			t.Fatal("write failure ignored")
		}
		if revoked {
			if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); !errors.Is(err, ErrRevoked) {
				t.Fatal(err)
			}
		}
		if calls != 1 {
			t.Fatal("sent after persistence failure")
		}
	}
}

func TestRefusesInvalidStateAndRequests(t *testing.T) {
	for _, raw := range []string{"null", "{", strings.Repeat("x", (64<<10)+1), `{"server_time_offset_ms":"bad"}`, `{"server_time_offset_ms":null}`, `{"server_time_offset_ms":31536000001}`} {
		cfg := config(t)
		if err := os.WriteFile(filepath.Join(cfg.Home, "state", "sync.json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(t.Context(), cfg); err == nil {
			t.Fatal("invalid state accepted")
		}
	}
	cfg := config(t)
	cfg.Transport = handlerTransport{http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("invalid request sent") })}
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"https://other.test/v1/device/membership", "//other.test/v1/device/membership", "/v1/device/membership#fragment", "/v1/device/unknown"} {
		if _, err = c.Send(t.Context(), "GET", path, nil, ""); err == nil {
			t.Fatal("invalid target accepted")
		}
	}
	if _, err = c.Send(t.Context(), "POST", "/v1/device/events", EventUpload{Records: []UploadEvent{{Detail: "standard"}}}, ""); err == nil {
		t.Fatal("missing idempotency key")
	}
	if _, err = c.Send(t.Context(), "POST", "/v1/device/state", (*DeviceState)(nil), ""); err == nil {
		t.Fatal("nil body accepted")
	}
	cfg.Key = func(context.Context) (ed25519.PrivateKey, error) { return nil, errors.New("key unavailable") }
	c, err = New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Send(t.Context(), "GET", "/v1/device/membership", nil, ""); err == nil {
		t.Fatal("missing key accepted")
	}
}
