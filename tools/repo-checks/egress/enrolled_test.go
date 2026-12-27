// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	enrolledOrigin   = "https://example.com:8443"
	enrolledDevice   = "dev_00000000000000000000000001"
	enrolledApproval = "apr_00000000000000000000000001"
)

// enrolledRecorder is the Control of the tests below: no socket, a fixed clock. It answers each request of the
// three commands with success and records it as "METHOD /path", with its header names and the member names of its
// JSON body.
type enrolledRecorder struct {
	t        *testing.T
	now      time.Time
	requests []string
	headers  []string
	bodies   map[string][]string
}

func (e *enrolledRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	if got := r.URL.Scheme + "://" + r.URL.Host; got != enrolledOrigin || r.URL.User != nil {
		e.t.Errorf("request to %s, want the configured origin", got)
	}
	request := r.Method + " " + strings.ReplaceAll(r.URL.Path, enrolledApproval, "{id}")
	e.requests = append(e.requests, request)
	if (r.Header.Get("Signature") == "") != (request == "GET /healthz") {
		e.t.Errorf("%s: signature %q", request, r.Header.Get("Signature"))
	}
	for name := range r.Header {
		if !slices.Contains(e.headers, name) {
			e.headers = append(e.headers, name)
		}
	}
	if r.Header.Get("Content-Type") != "" && r.Header.Get("Content-Encoding") == "" {
		var body any
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			e.t.Errorf("%s: body: %v", request, err)
		}
		e.bodies[request] = memberNames(body)
	}
	view := func(state string) string {
		return `{"id":"` + enrolledApproval + `","display_id":"r_9QX4K1","state":"` + state + `","expires_at":"2026-12-03T00:30:00Z"}`
	}
	answers := map[string]string{
		"GET /healthz":                           `{}`,
		"GET /v1/device/membership":              `{}`,
		"POST /v1/device/scans":                  `{"id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z"}`,
		"POST /v1/device/approvals":              view("pending"),
		"GET /v1/device/approvals/{id}/wait":     view("approved"),
		"POST /v1/device/approvals/{id}/consume": view("consumed"),
	}
	answer, ok := answers[request]
	if !ok {
		return nil, fmt.Errorf("unexpected request %s", request)
	}
	response := controlResponse(http.StatusOK, answer)
	response.Header.Set("Date", e.now.Format(http.TimeFormat))
	return response, nil
}

// memberNames are the sorted, distinct member names of a JSON document at any depth.
func memberNames(v any) []string {
	var names []string
	switch v := v.(type) {
	case map[string]any:
		for name, member := range v {
			names = append(append(names, name), memberNames(member)...)
		}
	case []any:
		for _, item := range v {
			names = append(names, memberNames(item)...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// quotedNames are the sorted code spans of the one paragraph of doc that starts with start.
func quotedNames(t *testing.T, doc, start string) []string {
	t.Helper()
	if n := strings.Count(doc, "\n\n"+start); n != 1 {
		t.Fatalf("PRIVACY.md has %d paragraphs that start with %q, want 1", n, start)
	}
	_, rest, _ := strings.Cut(doc, "\n\n"+start)
	paragraph, _, _ := strings.Cut(rest, "\n\n")
	var names []string
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(paragraph, -1) {
		names = append(names, m[1])
	}
	slices.Sort(names)
	return names
}

// NFR-0.1: on an enrolled device the device client makes, for an approver-routed Ask of the hook, for the Control
// check of guard doctor and for a scan upload, exactly the requests that PRIVACY.md lists for that command, all to
// the configured origin, with exactly the headers and approval fields it names. The clients run in this process on
// an injected transport; the commands themselves are not run.
func TestEnrolledDeviceRequests(t *testing.T) {
	raw, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	documented, err := parseControlDestinations(doc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pins := json.RawMessage(`{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}`)
	home := t.TempDir()
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", Label: "acme", DeviceID: enrolledDevice, OrgID: "org_00000000000000000000000001",
		ControlURL: enrolledOrigin, PublicKey: base64.StdEncoding.EncodeToString(der), Keyset: pins,
	}); err != nil {
		t.Fatal(err)
	}
	headers, bodies := []string{}, map[string][]string{}
	recorded := map[string][]string{}
	for command, run := range map[string]func(context.Context, *controlclient.Client) error{
		"guard hook": func(ctx context.Context, c *controlclient.Client) error {
			return resolveApproval(ctx, c, home, now)
		},
		"guard doctor": func(ctx context.Context, c *controlclient.Client) error { return c.Probe(ctx) },
		"scan --upload": func(ctx context.Context, c *controlclient.Client) error {
			_, err := c.SendScan(ctx, controlclient.ScanUpload{ClientScanID: "01939c5e-0000-7000-8000-000000000001", Gzip: []byte{0x1f, 0x8b}})
			return err
		},
	} {
		control := &enrolledRecorder{t: t, now: now, headers: headers, bodies: bodies}
		client, err := controlclient.New(t.Context(), controlclient.Config{
			Origin: enrolledOrigin, Home: home, DeviceID: enrolledDevice, Version: "0.1.0", OS: "linux", Arch: "amd64",
			Now: func() time.Time { return now }, Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil }, Transport: control,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := run(t.Context(), client); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		recorded[command], headers = control.requests, control.headers
	}
	if diff := cmp.Diff(documented, recorded); diff != "" {
		t.Errorf("requests of an enrolled device (-PRIVACY.md +recorded):\n%s", diff)
	}
	slices.Sort(headers)
	if diff := cmp.Diff(quotedNames(t, doc, "The signed requests of these commands carry the headers"), headers); diff != "" {
		t.Errorf("headers (-PRIVACY.md +recorded):\n%s", diff)
	}
	for request, start := range map[string]string{
		"POST /v1/device/approvals":              "The approval request body contains",
		"POST /v1/device/approvals/{id}/consume": "The consumption body contains",
	} {
		if diff := cmp.Diff(quotedNames(t, doc, start), bodies[request]); diff != "" {
			t.Errorf("%s fields (-PRIVACY.md +recorded):\n%s", request, diff)
		}
	}
}

// resolveApproval runs an approver-routed Ask with every binding set: created, held, approved and consumed.
func resolveApproval(ctx context.Context, c *controlclient.Client, home string, now time.Time) error {
	digest, unbound := "sha256:"+strings.Repeat("7", 64), true
	answer := controlclient.Approvals{
		Client: c, Home: home, Now: func() time.Time { return now },
		NewUUID: func() string { return "00000000-0000-4000-8000-000000000001" },
	}.Resolve(ctx, controlclient.ApprovalQuery{
		Key: strings.Repeat("a", 32), Fingerprint: digest, RuleID: "user/install-approvers", Group: "release", Reason: "Installing software.",
		PolicyHash: digest, SessionMode: "interactive", Client: "claude-code", EventID: "evt_01jd4a9c2e5h8k1n4q7t0w3z6b",
		TimeoutS: 1800, HoldS: 90, GrantValidS: 300, Started: now, BundleVersion: 1, SessionID: "session", ClientVersion: "1.0.0",
		Kind: "shell", NativeTool: "Bash",
		Bind: func() (string, string, schema.Bindings, []string, error) {
			return digest, digest, schema.Bindings{
				GitHead: strings.Repeat("a", 40), GitRemoteURL: "https://example.com/acme/app",
				FileSHA256: []schema.FileBinding{{Path: "main.tf", SHA256: digest}}, FileUnbound: &unbound,
				EnvSHA256: digest, MCPLaunchID: digest, MCPToolHash: digest,
			}, []string{"TF_VAR_region"}, nil
		},
	})
	if answer.State != controlclient.ApprovalAllowed {
		return fmt.Errorf("approval answered %q", answer.State)
	}
	return nil
}
