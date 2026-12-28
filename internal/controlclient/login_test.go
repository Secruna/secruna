// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoginComposeOrigin(t *testing.T) {
	for _, origin := range []string{"https://localhost:8443", "http://localhost:8080"} {
		cfg, _ := loginFixture(t)
		cfg.Origin = origin
		loginServer(t, &cfg, func(w http.ResponseWriter, _ int) {
			_, _ = io.WriteString(w, strings.ReplaceAll(loginResult(), "https://example.com", origin))
		})
		transport := cfg.Transport
		cfg.Transport = loginTransportFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" {
				t.Error("HTTP origin reached transport")
			}
			res, err := transport.RoundTrip(r)
			if err == nil {
				raw, readErr := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if readErr != nil {
					t.Fatal(readErr)
				}
				res.Body = io.NopCloser(strings.NewReader(strings.ReplaceAll(string(raw), "https://example.com", origin)))
			}
			return res, err
		})
		_, err := Login(t.Context(), cfg)
		if (err == nil) != strings.HasPrefix(origin, "https:") {
			t.Fatalf("origin validation: %v", err)
		}
	}
}

func loginFixture(t *testing.T) (LoginConfig, *[]time.Duration) {
	t.Helper()
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	waits := []time.Duration{}
	cfg := LoginConfig{SystemFile: filepath.Join(t.TempDir(), "control.yaml"), Origin: "https://example.com", Home: t.TempDir(), Key: testKey(), KeyStorage: "file", Label: "custom-label", OS: "linux", OSVersion: "1", Arch: "amd64", Version: "0.1.0", Now: func() time.Time { return now }, Wait: func(_ context.Context, d time.Duration) error { waits = append(waits, d); now = now.Add(d); return nil }}
	cfg.Show = func(_ context.Context, c Challenge, fingerprint string) error {
		h := sha256.Sum256(testKey().Public().(ed25519.PublicKey))
		if c.UserCode != "BCDF-GHJK" || fingerprint != hex.EncodeToString(h[:])[:12] {
			t.Error("display contract")
		}
		return nil
	}
	return cfg, &waits
}

// carriesPrivateKey reports whether doc holds the seed of key as raw bytes, hexadecimal, a list of byte values or
// base64 of either alphabet. The seed is also found inside longer encoded values (the 64-byte key, PKCS #8), where
// it can start at any of the three base64 alignments. JSON strings are searched after unescaping too.
func carriesPrivateKey(doc []byte, key ed25519.PrivateKey) bool {
	seed := key.Seed()
	numbers := make([]string, len(seed))
	for i, b := range seed {
		numbers[i] = strconv.Itoa(int(b))
	}
	forms := []string{string(seed)}
	for offset := range 3 {
		part := seed[offset : offset+27]
		forms = append(forms, base64.RawStdEncoding.EncodeToString(part), base64.RawURLEncoding.EncodeToString(part))
	}
	found := func(text string) bool {
		return slices.ContainsFunc(forms, func(form string) bool { return strings.Contains(text, form) }) ||
			strings.Contains(strings.ToLower(text), hex.EncodeToString(seed)) ||
			strings.Contains(strings.Join(strings.Fields(text), ""), strings.Join(numbers, ","))
	}
	if found(string(doc)) {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(doc))
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if text, ok := token.(string); ok && found(text) {
			return true
		}
	}
}

func TestCarriesPrivateKey(t *testing.T) {
	// A seed of valid UTF-8 that JSON must escape: the raw form is visible only after unescaping.
	key := ed25519.NewKeyFromSeed([]byte("0123456789abcdef\"\\\n\t<>&89ABCDEFG"))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	list := make([]int, len(key))
	for i, b := range key {
		list[i] = int(b)
	}
	for name, value := range map[string]any{
		"raw seed": string(key.Seed()), "byte list": list,
		"hex seed": hex.EncodeToString(key.Seed()), "hex key": strings.ToUpper(hex.EncodeToString(key)),
		"base64 seed": key.Seed(), "base64 key": []byte(key), "base64 PKCS #8": der,
		"base64url key": base64.RawURLEncoding.EncodeToString(key), "shifted base64": append([]byte{1}, key...),
	} {
		doc, err := json.Marshal(map[string]any{"field": value})
		if err != nil {
			t.Fatal(err)
		}
		if !carriesPrivateKey(doc, key) {
			t.Errorf("%s not recognised in %s", name, doc)
		}
	}
	public := key.Public().(ed25519.PublicKey)
	doc, err := json.Marshal(map[string]any{"base64": []byte(public), "hex": hex.EncodeToString(public), "proof": ed25519.Sign(key, []byte("acme"))})
	if err != nil {
		t.Fatal(err)
	}
	if carriesPrivateKey(doc, key) {
		t.Errorf("public material taken for the private key: %s", doc)
	}
}

func loginResult() string {
	return `{"device_id":"dev_00000000000000000000000001","org_id":"org_00000000000000000000000001","org_name":"acme","user":{"id":"usr_00000000000000000000000001","display":"Alice"},"control_url":"https://example.com","server_time":"2026-12-03T00:00:00Z","keyset":{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(testKey().Public().(ed25519.PublicKey)) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}}`
}

func loginServer(t *testing.T, cfg *LoginConfig, poll func(http.ResponseWriter, int)) {
	t.Helper()
	calls := 0
	cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if carriesPrivateKey(raw, testKey()) {
			t.Fatal("private key in request")
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			t.Fatal("invalid request")
		}
		switch r.URL.Path {
		case "/v1/device-auth/start":
			if body["device_label"] != "custom-label" || body["host_name"] != nil {
				t.Error("label contract")
			}
			if cfg.Existing != nil && body["existing_device_id"] != cfg.Existing.DeviceID {
				t.Error("missing refresh identity")
			}
			_, _ = io.WriteString(w, `{"device_code":"abcdefghijklmnopqrstuvwxyz0123456789","user_code":"BCDF-GHJK","verification_uri":"https://example.com/device","verification_uri_complete":"https://example.com/device?user_code=BCDF-GHJK","interval":5,"expires_in":600}`)
		case "/v1/device-auth/poll":
			proof, _ := base64.StdEncoding.DecodeString(body["proof"].(string))
			key := testKey().Public().(ed25519.PublicKey)
			if !ed25519.Verify(key, []byte("secruna-device-auth-v1:abcdefghijklmnopqrstuvwxyz0123456789"), proof) || ed25519.Verify(key, []byte("secruna-device-auth/v1\nabcdefghijklmnopqrstuvwxyz0123456789"), proof) {
				t.Fatal("proof prefix")
			}
			calls++
			poll(w, calls)
		default:
			t.Fatal("unexpected endpoint")
		}
	})}
}

func TestLoginPollingPinningAndRefresh(t *testing.T) {
	cfg, waits := loginFixture(t)
	loginServer(t, &cfg, func(w http.ResponseWriter, n int) {
		switch n {
		case 1:
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
		case 2:
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"slow_down"}`)
		default:
			_, _ = io.WriteString(w, loginResult())
		}
	})
	device, err := Login(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*waits, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second}) {
		t.Fatalf("waits %v", *waits)
	}
	device.SyncTimer = "declined"
	if err = SaveDevice(t.Context(), cfg.Home, device); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(cfg.Home, "control/device.json"))
	// Windows has no permission bits; the access list is checked in device_windows_test.go.
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatal("mode", err)
	}
	before, err := os.ReadFile(filepath.Join(cfg.Home, "control/device.json"))
	if err != nil {
		t.Fatal(err)
	}
	if carriesPrivateKey(before, testKey()) {
		t.Fatal("private key persisted")
	}
	cfg.Existing = &device
	rotated := strings.ReplaceAll(loginResult(), "acme-bundle-1", "acme-bundle-2")
	rotatedKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	rotated = strings.ReplaceAll(rotated, base64.StdEncoding.EncodeToString(testKey().Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(rotatedKey.Public().(ed25519.PublicKey)))
	loginServer(t, &cfg, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, rotated) })
	refreshed, err := Login(t.Context(), cfg)
	if err != nil || refreshed.DeviceID != device.DeviceID {
		t.Fatal("refresh identity", err)
	}
	var result loginResultBody
	if err = json.Unmarshal([]byte(rotated), &result); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(refreshed.Keyset, result.Keyset) || bytes.Equal(refreshed.Keyset, device.Keyset) {
		t.Fatal("refresh did not replace pinned key set")
	}
	loginServer(t, &cfg, func(w http.ResponseWriter, _ int) {
		_, _ = io.WriteString(w, strings.Replace(loginResult(), "dev_00000000000000000000000001", "dev_00000000000000000000000002", 1))
	})
	// Login writes no state; a refused refresh must hand the caller nothing to save.
	// The CLI's writer is covered by TestLoginRefusedRefreshPreservesPinsAndBundle.
	if got, err := Login(t.Context(), cfg); err == nil || !reflect.DeepEqual(got, Device{}) {
		t.Fatalf("refresh accepted a new identity or returned pins: %v", err)
	}
}

func TestLoginSendsHostFacts(t *testing.T) {
	cfg, _ := loginFixture(t)
	cfg.OSVersion = "14.5"
	cfg.Clients = []LoginClient{{Client: "claude-code", Version: "2.1.0"}, {Client: "cursor", Version: "1.4.2"}}
	loginServer(t, &cfg, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, loginResult()) })
	inner := cfg.Transport
	var start struct {
		OSVersion string        `json:"os_version"`
		Clients   []LoginClient `json:"clients"`
	}
	cfg.Transport = loginTransportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/device-auth/start" {
			raw, err := io.ReadAll(r.Body)
			if err != nil || json.Unmarshal(raw, &start) != nil {
				t.Fatal("start body", err)
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return inner.RoundTrip(r)
	})
	if _, err := Login(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if start.OSVersion != "14.5" || !reflect.DeepEqual(start.Clients, cfg.Clients) {
		t.Fatalf("host facts: %+v", start)
	}
	for _, clients := range [][]LoginClient{
		{{Client: "claude-code\n", Version: "1"}},
		{{Client: "claude-code", Version: ""}},
		{{Client: "claude-code", Version: strings.Repeat("1", 65)}},
		make([]LoginClient, 17),
	} {
		cfg.Clients = clients
		if _, err := Login(t.Context(), cfg); err == nil {
			t.Fatalf("invalid clients accepted: %v", clients)
		}
	}
}

// The golden file is shared with the server's pending-request test: the browser
// shows its first eight characters, and only the CLI shows the last four.
func TestLoginFingerprintGolden(t *testing.T) {
	golden, err := os.ReadFile("testdata/device-auth-fingerprint.golden")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := loginFixture(t)
	var shown string
	cfg.Show = func(_ context.Context, _ Challenge, fingerprint string) error {
		shown = fingerprint
		return nil
	}
	loginServer(t, &cfg, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, loginResult()) })
	if _, err = Login(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(golden)); shown != want || len(shown) != 12 {
		t.Fatalf("printed fingerprint %q, golden %q", shown, want)
	}
}

func TestLoginRefusals(t *testing.T) {
	for _, response := range []string{`{}`, `{"error":"access_denied"}`, `{"error":"expired_token"}`, `{"error":"unknown"}`, strings.Repeat("[", 40), strings.Repeat("x", (64<<10)+1), strings.Replace(loginResult(), "https://example.com", "http://example.com", 1), strings.Replace(loginResult(), "ed25519", "unknown", 1)} {
		t.Run("response", func(t *testing.T) {
			cfg, _ := loginFixture(t)
			loginServer(t, &cfg, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, response) })
			if _, err := Login(t.Context(), cfg); err == nil {
				t.Fatal("invalid result accepted")
			}
		})
	}
	cfg, _ := loginFixture(t)
	cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme == "http" {
			t.Error("downgrade redirect reached HTTP destination")
			_, _ = io.WriteString(w, loginResult())
			return
		}
		w.Header().Set("Location", "http://example.com/device")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, `{}`)
	})}
	if _, err := Login(t.Context(), cfg); err == nil {
		t.Fatal("downgrade redirect accepted")
	}
}

type loginTransportFunc func(*http.Request) (*http.Response, error)

func (f loginTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
