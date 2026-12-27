// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

type enrolmentJSON struct {
	Policy struct {
		MaxAgeHours *int    `json:"max_age_hours"`
		Stale       *bool   `json:"stale"`
		LastError   *string `json:"last_error"`
		Source      string  `json:"source"`
	} `json:"policy"`
	Device struct {
		Enrolled bool   `json:"enrolled"`
		DeviceID string `json:"device_id"`
		Revoked  *bool  `json:"revoked"`
	} `json:"device"`
}

// TestStatusEnrolmentDetail follows one device through guard status: a fresh sync under policy.max_age_hours, a day
// without Control (stale, with the sync error), a membership the hook cannot rely on (stale, fail closed) and a
// revocation (FR-4.4, FR-4.13).
func TestStatusEnrolmentDetail(t *testing.T) {
	const deviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	keyset, envs := syncVectorEnvelopes(t)
	home := filepath.Join(statusHome(t), ".secruna")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: deviceID, OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	_, _, m := settingsMembership(t, "user_choice", false)
	hours := 24
	m.Policy = &bundle.PolicySettings{MaxAgeHours: &hours}
	membership := sealConformance(t, bundle.MembershipPayloadType, m)

	var now time.Time
	var answer func(*http.Request) (int, []byte) // status 0: Control is unreachable
	ctx := withSyncDeps(t.Context(), syncDeps{
		now:    func() time.Time { return now },
		jitter: func() float64 { return 0 },
		key:    func(context.Context) (ed25519.PrivateKey, error) { return key, nil },
		transport: syncRoundTrip(func(r *http.Request) (*http.Response, error) {
			status, body := answer(r)
			if status == 0 {
				return nil, errors.New("no route to host")
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
		}),
	})
	syncAt := func(at time.Time) int {
		now = at
		var out bytes.Buffer
		code := Run(ctx, []string{"sync", "--home", home}, &out, &out, Build{Version: "0.1.0"})
		t.Logf("sync exit %d: %s", code, out.String())
		return code
	}
	status := func(at time.Time) (enrolmentJSON, string) {
		t.Helper()
		run := func(args ...string) string {
			var stdout, stderr bytes.Buffer
			code := ExitOK
			cmd := guardStatusCommand(ctx, &stdout, &stderr, Build{Version: "0.1.0"}, &code, func() time.Time { return at })
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			return stdout.String()
		}
		raw := run("--json")
		if err := validateGuardStatus([]byte(raw)); err != nil {
			t.Fatalf("status JSON does not match its schema: %v\n%s", err, raw)
		}
		var s enrolmentJSON
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		return s, run()
	}
	check := func(at time.Time, stale, revoked bool, lastError string, lines ...string) {
		t.Helper()
		s, text := status(at)
		if !s.Device.Enrolled || s.Device.DeviceID != deviceID || s.Device.Revoked == nil || *s.Device.Revoked != revoked {
			t.Errorf("device = %+v, want %s with revoked %t", s.Device, deviceID, revoked)
		}
		if s.Policy.Stale == nil || *s.Policy.Stale != stale {
			t.Errorf("stale = %v, want %t", s.Policy.Stale, stale)
		}
		if got := s.Policy.LastError; (got == nil) != (lastError == "") || (got != nil && *got != lastError) {
			t.Errorf("last_error = %v, want %q", got, lastError)
		}
		for _, l := range lines {
			if !strings.Contains(text, l) {
				t.Errorf("text form lacks %q:\n%s", l, text)
			}
		}
	}

	t0 := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	answer = func(r *http.Request) (int, []byte) {
		switch r.URL.Path {
		case "/v1/device/membership":
			return 200, membership
		case "/v1/device/bundle":
			return 200, envs["BV-01"]
		case "/v1/device/events":
			var batch struct {
				LastSeq int64 `json:"last_seq"`
			}
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				return 400, nil
			}
			body, _ := json.Marshal(map[string]any{"accepted": 1, "duplicates": 0, "acknowledged_through_seq": batch.LastSeq, "acknowledged_through_hash": "", "chain_status": "continuous"})
			return 200, body
		case "/v1/device/state":
			return 200, []byte(stateAnswer)
		}
		return 200, []byte(`{}`)
	}
	if code := syncAt(t0); code != ExitOK {
		t.Fatalf("first sync exit %d", code)
	}
	check(t0.Add(2*time.Hour), false, false, "", "device        enrolled\n", "policy age 2 h, maximum 24 h\n")
	if s, _ := status(t0); s.Policy.MaxAgeHours == nil || *s.Policy.MaxAgeHours != 24 || s.Policy.Source != "control" {
		t.Errorf("policy = %+v, want max_age_hours 24 from Control", s.Policy)
	}

	answer = func(*http.Request) (int, []byte) { return 0, nil }
	day := t0.Add(25 * time.Hour)
	if code := syncAt(day); code == ExitOK {
		t.Fatal("a sync with Control unreachable reported success")
	}
	check(day, true, false, "sync.network", "policy age 25 h exceeds the maximum of 24 h\n", "last sync error: sync.network\n")

	answer = func(*http.Request) (int, []byte) { return 403, []byte(`{"code":"device.revoked"}`) }
	if code := syncAt(day.Add(time.Minute)); code == ExitOK {
		t.Fatal("a sync of a revoked device reported success")
	}
	check(day.Add(time.Minute), true, true, "sync.revoked", "device        enrolment revoked — run secruna logout, then secruna login\n")

	// Without the record of the verified membership the hook applies the smallest limit; status says so too.
	if err := os.Remove(filepath.Join(home, "state", "compiled", "index.json")); err != nil {
		t.Fatal(err)
	}
	check(t0.Add(time.Minute), true, true, "sync.revoked", "policy age not assessed: treated as over the maximum age\n")
}

// TestStatusUnreadableEnrolment: a device record that cannot be read is enrolled with its details left out, never
// "not revoked".
func TestStatusUnreadableEnrolment(t *testing.T) {
	for name, record := range map[string]string{
		"not JSON":           `{`,
		"revocation invalid": `{"device_id":"dev_01jd3m9x7k2q4w8e6r5t1y0v9z","revoked_at":"yesterday"}`,
	} {
		t.Run(name, func(t *testing.T) {
			statusWrite(t, filepath.Join(statusHome(t), ".secruna", "control", "device.json"), []byte(record))
			code, out := executeGuardStatus(t, "--json")
			var s enrolmentJSON
			if err := json.Unmarshal([]byte(out), &s); err != nil {
				t.Fatal(err)
			}
			if code != ExitFindings || !s.Device.Enrolled || s.Device.Revoked != nil {
				t.Errorf("exit %d, device = %+v; want enrolled with revoked not assessed", code, s.Device)
			}
		})
	}
}
