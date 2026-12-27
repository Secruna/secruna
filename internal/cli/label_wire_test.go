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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/schedule"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// TestLoginLabelKeepsHostNameOutOfRequests (SEC-160): `secruna login --label build-laptop`
// followed by `secruna sync --dry-run --show` runs through the command line with the product's
// enrolment client, device file, event log and device-state builder; only Control, the browser
// and the clocks are fakes. The real host name of this machine is the value that could leak, so the
// test reads it and asserts that no enrolment request body and no body the next sync would send
// carries it, and that the label is what enrolment and the state report send.
func TestLoginLabelKeepsHostNameOutOfRequests(t *testing.T) {
	const label = "build-laptop"
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Fatalf("host name: %v", err)
	}
	if strings.Contains(label, host) {
		t.Fatal("the host name is part of the test label; choose another label")
	}
	home := filepath.Join(statusHome(t), ".secruna")
	t.Setenv(keychain.EnvStorage, "file")
	at := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub, _ := key.Public().(ed25519.PublicKey)
	result := `{"device_id":"dev_01jd3m9x7k2q4w8e6r5t1y0v9z","org_id":"org_01jcz8p4m2n6q8r0s2t4v6w8x0","org_name":"acme",` +
		`"user":{"id":"usr_01jcz8p4m2n6q8r0s2t4v6w8x1","display":"Alice"},"control_url":"https://control.example.com",` +
		`"server_time":"2026-11-22T15:00:00Z","keyset":{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519",` +
		`"purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(pub) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}}`
	var bodies [][]byte
	control := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, raw)
		switch r.URL.Path {
		case "/v1/device-auth/start":
			_, _ = io.WriteString(w, `{"device_code":"abcdefghijklmnopqrstuvwxyz0123456789","user_code":"BCDF-GHJK",`+
				`"verification_uri":"https://control.example.com/device","verification_uri_complete":"https://control.example.com/device?user_code=BCDF-GHJK","interval":5,"expires_in":600}`)
		case "/v1/device-auth/poll":
			_, _ = io.WriteString(w, result)
		default:
			t.Errorf("unexpected enrolment request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ops := loginOperations{
		newKey: func() (ed25519.PrivateKey, error) { return key, nil },
		facts: func(context.Context) (string, []controlclient.LoginClient) {
			return "14.5", []controlclient.LoginClient{}
		},
		browse: func(context.Context, string) error { return nil },
		// The product's enrolment client with the configuration the command line built; the
		// test replaces only the transport and the clocks.
		login: func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
			cfg.Transport = sendTo(control)
			cfg.SystemFile = filepath.Join(t.TempDir(), "control.yaml") // never the pin of the host that runs the test
			cfg.Now = func() time.Time { return at }
			cfg.Wait = func(context.Context, time.Duration) error { return nil }
			return controlclient.Login(ctx, cfg)
		},
		sync: func(ctx context.Context, _ []string, _, _ io.Writer, _ Build) int {
			device, err := controlclient.ReadDevice(ctx, home)
			if err != nil {
				t.Fatal(err)
			}
			setChoiceMembership(ctx, t, home, device)
			return ExitOK
		},
		policy: func(context.Context) string { return "" },
	}
	var term, out, errOut bytes.Buffer
	if code := loginWith(t.Context(), loginFlags{origin: "https://control.example.com", label: label, noTimer: true}, home, &term, &out, &errOut, Build{Version: "0.1.0"}, ops); code != ExitOK {
		t.Fatalf("login exit %d: %s", code, errOut.String())
	}
	if strings.Contains(term.String(), host) {
		t.Error("login with --label asked for a label with the host name as default")
	}
	if len(bodies) != 2 {
		t.Fatalf("%d enrolment bodies, want start and poll", len(bodies))
	}
	enrolment := len(bodies)
	// One record in the event log, so that the next sync sends an event batch.
	if err := appendGuardEvent(t.Context(), home, "0.1.0", func() time.Time { return at }, func(env event.Envelope) (event.Record, error) {
		return event.NewError(env, schema.EventError{Code: "test.label"})
	}); err != nil {
		t.Fatal(err)
	}

	ctx := withSyncDeps(t.Context(), syncDeps{
		now:    func() time.Time { return at },
		jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return nil, errors.New("the dry run loads no key")
		},
		transport: syncRoundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("the dry run made a request")
			return nil, errors.New("no route to host")
		}),
	})
	attempts := watchEgress(t, "control.example.com")
	var stdout, stderr bytes.Buffer
	if code := Run(ctx, []string{"sync", "--home", home, "--dry-run", "--show"}, &stdout, &stderr, Build{Version: "0.1.0"}); code != ExitOK {
		t.Fatalf("sync --dry-run --show exit %d: %s", code, stderr.String())
	}
	if n := attempts(); n != 0 {
		t.Errorf("the dry run tried to reach the network %d times, want none", n)
	}
	var shown struct {
		Requests []struct {
			Method, Path string
			Body         json.RawMessage
		} `json:"requests"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &shown); err != nil {
		t.Fatalf("printed %q: %v", stdout.String(), err)
	}
	batches := 0
	for _, r := range shown.Requests {
		if len(r.Body) > 0 {
			bodies = append(bodies, r.Body)
		}
		if r.Path == "/v1/device/events" {
			batches++
		}
	}
	if batches == 0 {
		t.Fatalf("the next sync sends no event batch: %s", stdout.String())
	}
	// The device-state report as the command line builds it from the enrolled device file; the
	// doctor status and the binary are fixtures (the home has no policy to compile).
	device, err := controlclient.ReadDevice(t.Context(), home)
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(binary, []byte("test executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := logoutStateWith(t.Context(), home, Build{Version: "0.1.0"}, device, logoutStateConfig{
		binary: binary, at: at, schedule: schedule.Config{OS: "linux", Home: home, UserHome: home, Binary: binary},
		status: doctor.Status{Policy: doctor.PolicyStatus{PolicyHash: "sha256:" + strings.Repeat("a", 64)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	bodies = append(bodies, state)

	want := `"device_label":"` + label + `"`
	if !bytes.Contains(bodies[0], []byte(want)) || !bytes.Contains(state, []byte(want)) {
		t.Error("the label is not what enrolment and the state report send")
	}
	// The first DNS label as well: macOS appends ".local", Control could be sent the short form.
	// A failure names the body, not the value: the host name stays out of the test output.
	short, _, _ := strings.Cut(host, ".")
	for i, b := range bodies {
		for _, v := range jsonStrings(t, b) {
			if strings.EqualFold(v, host) || strings.EqualFold(v, short) || (len(short) >= 8 && strings.Contains(strings.ToLower(v), strings.ToLower(short))) {
				t.Errorf("body %d (enrolment: %t) carries the host name", i, i < enrolment)
			}
		}
	}
}

// sendTo is a transport that serves each request with handler, in process.
func sendTo(handler http.Handler) syncRoundTrip {
	return func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	}
}

// jsonStrings returns every string value and member name of a JSON document.
func jsonStrings(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	var out []string
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("body %q: %v", raw, err)
		}
		if s, ok := tok.(string); ok {
			out = append(out, s)
		}
	}
}
