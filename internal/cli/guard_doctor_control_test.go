// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
)

// Check 9 through the device client on an enrolled home (guard-runtime §13.2): ok against a Control that answers,
// fail with a remedy when Control is down or the clock is off.
func TestDoctorControlCheck(t *testing.T) {
	keyset, _ := syncVectorEnvelopes(t)
	home := filepath.Join(t.TempDir(), ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		down       bool
		skew       time.Duration
		membership int // the status of every request but /healthz; 0: 200
		status     string
		detail     string // a fragment the result's Detail carries
		remedy     string // a fragment the result's Remedy carries; "": no remedy
	}{
		{name: "Control up", status: doctor.StatusOK, detail: "clock within 30 s"},
		{name: "Control down", down: true, status: doctor.StatusFail, detail: "GET /healthz", remedy: "whether Control is up"},
		{name: "clock 2 minutes off", skew: 2 * time.Minute, status: doctor.StatusFail, detail: "more than 30 s", remedy: "automatic date and time"},
		{name: "membership refused", membership: http.StatusInternalServerError, status: doctor.StatusFail, detail: "did not return 200 or 304", remedy: "run secruna sync"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := controlCheck(t.Context(), home, "0.1.0", syncDeps{
				now: func() time.Time { return now },
				key: func(context.Context) (ed25519.PrivateKey, error) {
					return ed25519.NewKeyFromSeed(make([]byte, 32)), nil
				},
				transport: syncRoundTrip(func(r *http.Request) (*http.Response, error) {
					if tc.down {
						return nil, errors.New("connection refused")
					}
					h := http.Header{"Date": {now.Add(tc.skew).Format(http.TimeFormat)}}
					code := http.StatusOK
					if tc.membership != 0 && r.URL.Path != "/healthz" {
						code = tc.membership
					}
					return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(bytes.NewReader([]byte("{}"))), Request: r}, nil
				}),
			})
			if got.Status != tc.status || !strings.Contains(got.Detail, tc.detail) || (tc.remedy == "") != (got.Remedy == "") || !strings.Contains(got.Remedy, tc.remedy) {
				t.Fatalf("check 9: %+v, want status %s, detail with %q and remedy with %q", got, tc.status, tc.detail, tc.remedy)
			}
		})
	}
}
