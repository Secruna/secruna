// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/controlclient/bundletest"
	"github.com/secruna/secruna/pkg/event"
)

func controlRows(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePrivacy(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"login", "logout", "sync"} {
		if err := documented(rows, command); err != nil {
			t.Fatal(err)
		}
		if _, err := cases(command); err != nil {
			t.Fatal(err)
		}
	}
	return rows
}

// Record real client requests with no sockets, keychain, browser or real clock.
// This complements the CLI's noninteractive refusal trace; it is not a full
// interactive CLI or OS-keychain integration test.
func TestControlRequestRecording(t *testing.T) {
	rows := controlRows(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://example.com:8443"
	const deviceID = "dev_00000000000000000000000001"
	pins := json.RawMessage(`{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}`)
	existing := controlclient.Device{Schema: "secruna.device/v1", Label: "acme", Keyset: pins, DeviceID: deviceID, OrgID: "org_00000000000000000000000001", ControlURL: origin, PublicKey: base64.StdEncoding.EncodeToString(der)}
	for _, tc := range []struct {
		name             string
		refresh, approve bool
	}{
		{"login denied", false, false},
		{"refresh denied", true, false},
		{"login approved", false, true},
		{"refresh approved", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			transport := controlRecorder(func(r *http.Request) (*http.Response, error) {
				if err := checkControlDestination(rows, "login", origin, r.URL.String()); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, r.URL.Path)
				body := recordedBody(t, r, key)
				switch r.URL.Path {
				case "/v1/device-auth/start":
					fields := []string{"client_id", "device_public_key", "key_alg", "key_storage", "device_label", "os", "os_version", "arch", "secruna_version", "clients"}
					if tc.refresh {
						fields = append(fields, "existing_device_id")
						if body["existing_device_id"] != deviceID {
							t.Fatal("refresh identity missing")
						}
					}
					requireFields(t, body, fields)
					return controlResponse(200, `{"device_code":"abcdefghijklmnopqrstuvwxyz0123456789","user_code":"BCDF-GHJK","verification_uri":"`+origin+`/device","verification_uri_complete":"`+origin+`/device?user_code=BCDF-GHJK","interval":5,"expires_in":600}`), nil
				case "/v1/device-auth/poll":
					requireFields(t, body, []string{"grant_type", "client_id", "device_code", "proof"})
					if tc.approve {
						return controlResponse(200, `{"device_id":"`+deviceID+`","org_id":"`+existing.OrgID+`","org_name":"acme","user":{"id":"usr_00000000000000000000000001","display":"Alice"},"control_url":"`+origin+`","server_time":"2026-12-03T00:00:00Z","keyset":`+string(pins)+`}`), nil
					}
					return controlResponse(400, `{"error":"access_denied"}`), nil
				default:
					t.Fatal("undocumented endpoint")
				}
				return nil, errors.New("unexpected request")
			})
			cfg := controlclient.LoginConfig{Origin: origin, Home: t.TempDir(), Key: key, KeyStorage: "file", Label: "acme", OS: "linux", OSVersion: "unknown", Arch: "amd64", Version: "0.1.0", Transport: transport, Now: func() time.Time { return now }, Wait: func(context.Context, time.Duration) error { return nil }, Show: func(_ context.Context, c controlclient.Challenge, _ string) error {
				return checkControlDestination(rows, "login", origin, c.VerificationURIComplete)
			}}
			if tc.refresh {
				cfg.Existing = &existing
			}
			device, err := controlclient.Login(ctx, cfg)
			if tc.approve {
				if err != nil || device.DeviceID != deviceID || !reflect.DeepEqual(device.Keyset, pins) {
					t.Fatalf("approved login or refresh failed: %v", err)
				}
			} else if err == nil {
				t.Fatal("denied login accepted")
			}
			if !reflect.DeepEqual(paths, []string{"/v1/device-auth/start", "/v1/device-auth/poll"}) {
				t.Fatalf("missing request recording: %v", paths)
			}
		})
	}
	home := t.TempDir()
	if err := controlclient.SaveDevice(ctx, home, existing); err != nil {
		t.Fatal(err)
	}
	var paths []string
	client, err := controlclient.New(ctx, controlclient.Config{Origin: origin, Home: home, DeviceID: deviceID, Version: "0.1.0", OS: "linux", Arch: "amd64", Now: func() time.Time { return now }, Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil }, Transport: controlRecorder(func(r *http.Request) (*http.Response, error) {
		if err := checkControlDestination(rows, "logout", origin, r.URL.String()); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, r.URL.Path)
		body := recordedBody(t, r, key)
		if r.Header.Get("Signature") == "" {
			t.Fatal("unsigned logout")
		}
		if strings.HasSuffix(r.URL.Path, "/cancel") {
			requireFields(t, body, []string{"reason"})
			if body["reason"] != "device_logout" {
				t.Fatal("wrong cancellation reason")
			}
		} else {
			requireFields(t, body, []string{"schema", "reported_at", "secruna_version", "device_label", "binary", "os", "arch", "policy", "clients", "tamper", "pause", "log", "logout", "sync_timer"})
			if body["logout"] != true || body["sync_timer"] != "declined" {
				t.Fatal("wrong logout state")
			}
		}
		return controlResponse(200, `{}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	cancelPath := "/v1/device/approvals/apr_00000000000000000000000001/cancel"
	if _, err := client.Send(ctx, "POST", cancelPath, controlclient.ApprovalCancel{Reason: "device_logout"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Send(ctx, "POST", "/v1/device/state", controlclient.DeviceState{Logout: true, SyncTimer: "declined"}, ""); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(paths, []string{cancelPath, "/v1/device/state"}) {
		t.Fatalf("missing logout recording: %v", paths)
	}
	recordSync(t, rows, home, origin, key, now)
	recordConditionalSync(t, rows, origin, key)
}

// recordSync runs a real sync of an enrolled device with no held documents:
// the membership is fetched and answered with a document that fails
// verification, so nothing is applied. Without a verified membership the
// device takes no bundle in that run (the bundle would select the stage of
// devices without a team); recordConditionalSync records the bundle fetch.
func recordSync(t *testing.T, rows map[string][]string, home, origin string, key ed25519.PrivateKey, now time.Time) {
	t.Helper()
	var paths []string
	err := controlclient.Sync(t.Context(), controlclient.SyncConfig{
		Home: home, Version: "0.1.0", OS: "linux", Arch: "amd64", Reason: "manual", GuardVersion: "0.1.0",
		Now: func() time.Time { return now }, Jitter: func() float64 { return 0 },
		Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil },
		Transport: controlRecorder(func(r *http.Request) (*http.Response, error) {
			if err := checkControlDestination(rows, "sync", origin, r.URL.String()); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, r.Method+" "+r.URL.Path)
			if r.Header.Get("Signature") == "" || r.Header.Get("If-None-Match") != "" {
				t.Fatal("unsigned or conditional fetch without a held document")
			}
			for name := range r.Header {
				if !slices.Contains(documentedSyncHeaders(), name) {
					t.Fatalf("undocumented header %s", name)
				}
			}
			if r.Body != nil {
				if raw, _ := io.ReadAll(io.LimitReader(r.Body, 1)); len(raw) != 0 {
					t.Fatal("fetch with a body")
				}
			}
			return controlResponse(200, `{}`), nil
		}),
		Log:     func(context.Context, func(event.Envelope) (event.Record, error)) error { return nil },
		Compile: func(context.Context, controlclient.Held) (string, error) { return "", errors.New("nothing to compile") },
	})
	if !errors.Is(err, controlclient.ErrRejected) {
		t.Fatalf("sync of rejected documents: %v", err)
	}
	if !reflect.DeepEqual(paths, []string{"GET /v1/device/membership"}) {
		t.Fatalf("missing sync recording: %v", paths)
	}
	for _, name := range []string{"membership", "bundle"} {
		if _, err := os.Stat(home + "/control/" + name + ".dsse.json"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a rejected document was written")
		}
	}
}

// recordConditionalSync runs two real syncs with the signed documents of the
// shared vectors: the first stores them with their entity tags, the second
// sends exactly those tags in If-None-Match and nothing else that PRIVACY.md
// does not name.
func recordConditionalSync(t *testing.T, rows map[string][]string, origin string, key ed25519.PrivateKey) {
	t.Helper()
	vectors := bundletest.Vectors(t, "../../..")
	documents := map[string][]byte{"/v1/device/membership": vectors["BV-04"].Envelope, "/v1/device/bundle": vectors["BV-01"].Envelope}
	tags := map[string]string{"/v1/device/membership": `"m1"`, "/v1/device/bundle": `"b1"`}
	home := t.TempDir()
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{Schema: "secruna.device/v1", Label: "acme", Keyset: vectors["BV-01"].KeySet, DeviceID: bundletest.DeviceID, OrgID: bundletest.OrgID, ControlURL: origin}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	for _, conditional := range []bool{false, true} {
		var paths []string
		err := controlclient.Sync(t.Context(), controlclient.SyncConfig{
			Home: home, Version: "0.1.0", OS: "linux", Arch: "amd64", Reason: "manual", GuardVersion: "0.1.0",
			Now: func() time.Time { return now }, Jitter: func() float64 { return 0 },
			Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil },
			Transport: controlRecorder(func(r *http.Request) (*http.Response, error) {
				if err := checkControlDestination(rows, "sync", origin, r.URL.String()); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, r.Method+" "+r.URL.Path)
				want := ""
				if conditional {
					want = tags[r.URL.Path]
				}
				if got := r.Header.Get("If-None-Match"); got != want {
					t.Fatalf("%s: If-None-Match %q, want %q", r.URL.Path, got, want)
				}
				for name := range r.Header {
					if !slices.Contains(documentedSyncHeaders(), name) {
						t.Fatalf("undocumented header %s", name)
					}
				}
				if conditional {
					return controlResponse(http.StatusNotModified, ""), nil
				}
				response := controlResponse(http.StatusOK, string(documents[r.URL.Path]))
				response.Header = http.Header{"Etag": {tags[r.URL.Path]}}
				return response, nil
			}),
			Log: func(context.Context, func(event.Envelope) (event.Record, error)) error { return nil },
			Compile: func(context.Context, controlclient.Held) (string, error) {
				return "sha256:" + strings.Repeat("0", 64), nil
			},
		})
		if err != nil {
			t.Fatalf("sync (conditional %t): %v", conditional, err)
		}
		if !reflect.DeepEqual(paths, []string{"GET /v1/device/membership", "GET /v1/device/bundle"}) {
			t.Fatalf("missing sync recording (conditional %t): %v", conditional, paths)
		}
	}
}

// documentedSyncHeaders are the request headers of the row secruna sync in PRIVACY.md.
func documentedSyncHeaders() []string {
	return []string{"Content-Digest", "If-None-Match", "Signature", "Signature-Input", "User-Agent"}
}

type controlRecorder func(*http.Request) (*http.Response, error)

func (f controlRecorder) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func controlResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func recordedBody(t *testing.T, r *http.Request, key ed25519.PrivateKey) map[string]any {
	t.Helper()
	raw, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || r.Method != "POST" {
		t.Fatal("invalid request")
	}
	for _, secret := range [][]byte{key, key.Seed()} {
		if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(secret)) {
			t.Fatal("private key in request")
		}
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		t.Fatal("invalid body")
	}
	return body
}

func requireFields(t *testing.T, body map[string]any, want []string) {
	t.Helper()
	var got []string
	for key := range body {
		got = append(got, key)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("wire fields %v, want %v", got, want)
	}
}

func TestControlDestinationBoundary(t *testing.T) {
	rows := controlRows(t)
	for _, command := range []string{"login", "logout", "sync"} {
		for _, tc := range []struct {
			target string
			good   bool
		}{
			{"https://example.com:8443/v1/device/state", true},
			{"https://other.test:8443/v1/device/state", false},
			{"https://example.com/v1/device/state", false},
			{"https://example.com.evil.test:8443/device", false},
			{"http://example.com:8443/device", false},
			{"https://user@example.com:8443/device", false},
			{"", false},
		} {
			if err := checkControlDestination(rows, command, "https://example.com:8443", tc.target); (err == nil) != tc.good {
				t.Fatalf("destination boundary: %v", err)
			}
		}
	}
	delete(rows, "logout")
	if checkControlDestination(rows, "logout", "https://example.com", "https://example.com/v1/device/state") == nil {
		t.Fatal("missing disclosure accepted")
	}
	if _, err := parsePrivacy("| `secruna` | `secruna scan` | configured Control origin | explicit | fields |\n"); err == nil {
		t.Fatal("unrelated command gained dynamic host permission")
	}
	// The enrolled-only cell declares no host for the traced (not enrolled)
	// run, and only `guard doctor` may carry it.
	enrolled := "| `secruna` | `secruna %s` | " + enrolledOnlyControl + " | explicit | fields |\n"
	doctor, err := parsePrivacy(fmt.Sprintf(enrolled, "guard doctor"))
	if err != nil || doctor["guard doctor"] != nil {
		t.Fatalf("guard doctor enrolled-only row: %v %v", doctor, err)
	}
	if _, err := parsePrivacy(fmt.Sprintf(enrolled, "scan")); err == nil {
		t.Fatal("unrelated command gained the enrolled-only Control origin")
	}
}

// Resolve the dynamic disclosure against this fixture's configured origin, never
// a wildcard: the host, scheme and port must all match before a request is recorded.
func checkControlDestination(rows map[string][]string, command, origin, target string) error {
	if !reflect.DeepEqual(rows[command], []string{"configured Control origin"}) {
		return errors.New("Control destination is not documented")
	}
	configured, err := url.Parse(origin)
	if err != nil || configured.Scheme != "https" || configured.Host == "" || configured.User != nil || configured.Path != "" || configured.RawQuery != "" || configured.Fragment != "" {
		return errors.New("invalid configured origin")
	}
	requested, err := url.Parse(target)
	if err != nil || requested.Scheme != configured.Scheme || requested.Host != configured.Host || requested.User != nil || requested.Fragment != "" {
		return errors.New("undocumented Control destination")
	}
	return nil
}
