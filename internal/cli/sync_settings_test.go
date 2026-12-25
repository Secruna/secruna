// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/controlclient"
)

// stateAnswer is the complete answer of Control to a device-state report.
const stateAnswer = `{"received_at":"2026-12-14T10:00:00.000Z","min_guard_version":"0.1.0","outdated":false,"revoked":false,"server_time":"2026-12-14T10:00:00.000Z"}`

// membershipControl answers the membership with body (304 when nil) and the bundle with 304, and keeps the
// device-state reports.
type membershipControl struct {
	mu         sync.Mutex
	membership []byte
	reports    []controlclient.DeviceState
}

func (c *membershipControl) RoundTrip(r *http.Request) (*http.Response, error) {
	respond := func(status int, body []byte) (*http.Response, error) {
		h := http.Header{}
		if status == 200 {
			h.Set("ETag", `"m1"`)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	}
	switch r.URL.Path {
	case "/v1/device/membership":
		if c.membership == nil {
			return respond(304, nil)
		}
		return respond(200, c.membership)
	case "/v1/device/bundle":
		return respond(304, nil)
	case "/v1/device/state":
		var report controlclient.DeviceState
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.reports = append(c.reports, report)
		c.mu.Unlock()
		return respond(200, []byte(stateAnswer))
	case "/v1/device/events":
		return respond(200, []byte(`{"accepted":0}`))
	}
	return respond(404, []byte(`{"code":"not_found"}`))
}

// settingsSyncHome enrols a fresh home with the identity and key set of the shared vectors, holding no membership.
func settingsSyncHome(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, ".secruna")
	t.Setenv("HOME", dir)
	t.Setenv("SECRUNA_HOME", home)
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: conformanceKeySet(t), Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T09:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	return home, key
}

// conformanceMembership is the signed membership BV-04 of the shared vectors, valid at 2026-11-22T15:00:00Z.
func conformanceMembership(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/conformance/bundle-verify.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		var v struct {
			ID       string          `json:"id"`
			Envelope json.RawMessage `json:"envelope"`
		}
		if json.Unmarshal(line, &v) == nil && v.ID == "BV-04" {
			return v.Envelope
		}
	}
	t.Fatal("BV-04 absent")
	return nil
}

// TestSyncReportsWithoutVerifiedSettings: when no membership copy verifies and Control has nothing new, secruna
// sync still sends the device-state report, with scan_upload left out (not assessed) rather than guessed, so
// Control's drift report keeps seeing the device.
func TestSyncReportsWithoutVerifiedSettings(t *testing.T) {
	home, key := settingsSyncHome(t)
	control := &membershipControl{}
	now := func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }
	ctx := cli.WithSyncTransport(t.Context(), now, key, control)
	var stdout, stderr bytes.Buffer
	code := cli.Run(ctx, []string{"sync", "--home", home, "--reason", "manual"}, &stdout, &stderr, cli.Build{Version: "0.1.3"})
	if code != cli.ExitOK || len(control.reports) != 1 {
		t.Fatalf("sync: exit %d, %d reports; stderr:\n%s", code, len(control.reports), stderr.String())
	}
	if r := control.reports[0]; r.ScanUpload != nil || r.Enrolment == nil {
		t.Errorf("report without verified settings: scan_upload %+v, enrolment %+v", r.ScanUpload, r.Enrolment)
	}
}

// TestSyncRecoversTamperedMembership: after the held copies are replaced on the device, secruna status refuses
// (not assessed); secruna sync fetches the membership again, and once it verifies, status and the device-state
// report carry the organisation's settings again.
func TestSyncRecoversTamperedMembership(t *testing.T) {
	home, key := settingsSyncHome(t)
	for _, name := range []string{"membership.dsse.json", "settings.dsse.json"} {
		if err := os.WriteFile(filepath.Join(home, "control", name), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := cli.Run(t.Context(), []string{"status"}, &stdout, &stderr, cli.Build{Version: "0.1.3"}); code == cli.ExitOK {
		t.Fatalf("status over tampered copies: exit %d\n%s", code, stdout.String())
	}
	control := &membershipControl{membership: conformanceMembership(t)}
	now := func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }
	ctx := cli.WithSyncTransport(t.Context(), now, key, control)
	stdout.Reset()
	stderr.Reset()
	code := cli.Run(ctx, []string{"sync", "--home", home, "--reason", "manual"}, &stdout, &stderr, cli.Build{Version: "0.1.3"})
	if code != cli.ExitOK || len(control.reports) != 1 {
		t.Fatalf("sync: exit %d, %d reports; stderr:\n%s", code, len(control.reports), stderr.String())
	}
	if r := control.reports[0].ScanUpload; r == nil || r.Mode != "on" || r.Source != "default" {
		t.Errorf("report after recovery: scan_upload %+v", r)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Run(t.Context(), []string{"status"}, &stdout, &stderr, cli.Build{Version: "0.1.3"}); code != cli.ExitOK ||
		!strings.Contains(stdout.String(), "scan upload   on (default)") {
		t.Errorf("status after recovery: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
}
