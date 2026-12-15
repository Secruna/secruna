// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
)

// TestUploadThroughDeviceClient runs the upload step of an enrolled home through the real device client with the
// production key source and an in-memory Control (scan-engine §10.5): the first upload is 201 with an scn_ id,
// the same client scan id again is 200, and both keep the scan's exit code with the header line. The key source
// loads the stored device key only when an upload is due (explicit or automatic); without a stored key the upload
// fails closed: a warning, exit 3 with --upload-required, and no request.
func TestUploadThroughDeviceClient(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".secruna")
	if err := controlclient.SaveDevice(t.Context(), home, loginDeviceFixture(t)); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	seen := map[string]bool{}

	var statuses []int

	control := syncRoundTrip(func(r *http.Request) (*http.Response, error) {
		status := 400

		zr, err := gzip.NewReader(r.Body)
		if err == nil && r.Method == "POST" && r.URL.String() == "https://example.com/v1/device/scans" &&
			r.Header.Get("Content-Encoding") == "gzip" && strings.HasPrefix(r.Header.Get("Signature"), "sig1=:") {
			var req struct {
				ClientScanID string `json:"client_scan_id"`
			}
			plain, _ := io.ReadAll(zr)
			if json.Unmarshal(plain, &req) == nil && req.ClientScanID == r.Header.Get("Idempotency-Key") && req.ClientScanID != "" {
				status = 201
				if seen[req.ClientScanID] {
					status = 200
				}
				seen[req.ClientScanID] = true
			}
		}

		statuses = append(statuses, status)
		h := http.Header{"Date": {now.Format(http.TimeFormat)}, "Content-Type": {"application/json"}}
		body := `{"id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z","received_at":"2026-12-01T10:00:00Z","findings":8}`

		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})

	run := func(key func(context.Context) (ed25519.PrivateKey, error), required bool) (int, string) {
		u := deviceUploadRun(t.Context(), uploadPlan{Mode: uploadExplicit}, required, home, Build{Version: "v0.1.0"}, nil, uploadDeps{
			now: func() time.Time { return now }, rand: bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)), key: key, transport: control, timeout: time.Second,
		})
		u.Queue = &fakeQueue{}

		var stderr bytes.Buffer
		code := finishUpload(t.Context(), u, uploadTestResult(t), ExitFindings, &stderr)

		return code, stderr.String()
	}

	// The production key source before a key is stored: no key, so a warning, exit 3 with --upload-required and
	// no request (fail closed).
	t.Setenv(keychain.EnvStorage, "file")

	production := scanUploadKey(true, home)
	if code, stderr := run(production, true); code != ExitInternal || !strings.Contains(stderr, "not uploaded") || len(statuses) != 0 {
		t.Fatalf("no device key: exit %d, stderr %q, requests %d", code, stderr, len(statuses))
	}

	// The enrolled device's key, where secruna login stores it: the production key source signs with it.
	stored := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	if _, err := keychain.Store(t.Context(), keychain.Options{Home: home, Account: loginDeviceFixture(t).DeviceID}, stored); err != nil {
		t.Fatal(err)
	}

	if key, err := production(t.Context()); err != nil || !key.Equal(stored) {
		t.Fatalf("production key source: %v, want the stored device key", err)
	}

	for i := range 2 {
		if code, stderr := run(production, true); code != ExitFindings || !strings.HasPrefix(stderr, "uploaded to ") {
			t.Fatalf("upload %d: exit %d, stderr %q", i+1, code, stderr)
		}
	}

	if len(statuses) != 2 || statuses[0] != 201 || statuses[1] != 200 {
		t.Fatalf("Control answered %v, want [201 200]", statuses)
	}

	// When no upload is due the key is never loaded, although it is stored: the scan path has no device key.
	if _, err := scanUploadKey(false, home)(t.Context()); !errors.Is(err, errNoScanKey) {
		t.Fatalf("key source without a due upload: %v, want errNoScanKey", err)
	}

	wired := newUploadRun(t.Context(), uploadPlan{Mode: uploadAutomatic}, true, home, Build{Version: "v0.1.0"}, nil)
	if _, ok := wired.Sender.(deviceSender); !ok {
		t.Fatalf("production sender = %T, want the device client", wired.Sender)
	}
}
