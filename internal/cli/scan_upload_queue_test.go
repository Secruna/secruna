// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/controlclient"
)

// TestQueuedScanCarriesOnlyTheProjection scans the redaction corpus (scan-engine §13.5) on an enrolled device
// whose Control cannot be reached: the queued file is the gzip upload request and nothing else, {client_scan_id,
// scan} with run.projection upload, and it holds no part of a planted secret and no absolute path of the run
// (ADR 0014, FR-4.19, SEC-19).
func TestQueuedScanCarriesOnlyTheProjection(t *testing.T) {
	planted := plantedSecrets(t, redactionCorpus, redactionPositions)
	fx := materialiseCorpus(t, redactionCorpus, t.TempDir())
	home := filepath.Join(fx.home, ".secruna")
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	enrolFixture(t, home, "https://control.example.com", key)

	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)

	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	down := roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: no route to host") })
	ctx := cli.WithUploadTransport(t.Context(), func() time.Time { return now }, key, down)

	var stdout, stderr bytes.Buffer
	if code := cli.Run(ctx, []string{"scan", "--scope", "all", "--fail-on", "none", "--today", "2026-12-14", fx.repo}, &stdout, &stderr, cli.Build{Version: "v0.1.0"}); code != cli.ExitOK {
		t.Fatalf("scan exit %d: %s", code, stderr.String())
	}

	dir := filepath.Join(home, "state", "scan-queue")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}

	items, err := controlclient.ScanQueue{Home: home, Now: func() time.Time { return now }}.Items(t.Context())
	if err != nil || len(items) != 1 || !slices.Equal(names, []string{items[0] + ".json.gz"}) {
		t.Fatalf("queue directory %v, items %v (%v); want exactly one queued request", names, items, err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, names[0]))
	if err != nil {
		t.Fatal(err)
	}

	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the queued file is not gzip: %v", err)
	}

	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}

	var req map[string]json.RawMessage
	if err := json.Unmarshal(plain, &req); err != nil || len(req) != 2 || string(req["client_scan_id"]) != `"`+items[0]+`"` {
		t.Fatalf("the queued request has %d members (%v), want client_scan_id and scan", len(req), err)
	}

	var scan struct {
		Run struct {
			Projection string `json:"projection"`
		} `json:"run"`
	}
	if err := json.Unmarshal(req["scan"], &scan); err != nil || scan.Run.Projection != "upload" {
		t.Fatalf("the queued scan is not the upload projection: %q (%v)", scan.Run.Projection, err)
	}

	for _, i := range newLeakIndex(t, planted).leaks(plain) {
		t.Errorf("the queued file holds part of planted secret %s", planted[i])
	}

	for _, p := range []string{fx.work, fx.repo, fx.home} {
		if bytes.Contains(plain, []byte(p)) {
			t.Errorf("the queued file holds an absolute path of the run")
		}
	}
}

// enrolFixture makes home ($SECRUNA_HOME) the state of a device with key, enrolled in the Control at controlURL,
// with the retained settings of the conformance vectors.
func enrolFixture(t *testing.T, home, controlURL string, key ed25519.PrivateKey) {
	t.Helper()
	pub, _ := key.Public().(ed25519.PublicKey)

	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: controlURL, KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: conformanceKeySet(t), Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-12-13T09:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	retainConformanceSettings(t, home)
}

// roundTrip is an http.RoundTripper made of a function.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
