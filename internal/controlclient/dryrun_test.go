// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// shownRequest is one element of the requests printed by secruna sync --dry-run --show.
type shownRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// recordingTransport records every request, body included, and passes it on.
type recordingTransport struct {
	mu    sync.Mutex
	inner http.RoundTripper
	seen  []shownRequest
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	r.mu.Lock()
	r.seen = append(r.seen, shownRequest{Method: req.Method, Path: req.URL.Path, Body: body})
	r.mu.Unlock()
	if r.inner == nil {
		return nil, errors.New("no route to Control")
	}
	return r.inner.RoundTrip(req)
}

// egressWatch records every attempt of this process to reach a host by name: each look-up through
// net.DefaultResolver (which every net.Dialer and http.Transport without a resolver of its own
// uses) and each request through http.DefaultTransport. Both are refused.
type egressWatch struct {
	mu   sync.Mutex
	seen []string
}

func (w *egressWatch) add(what string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen = append(w.seen, what)
}

func (w *egressWatch) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.seen)
}

// watchEgress installs the watch until the test ends; the test must not run in parallel. It first
// proves that the watch sees a dial and a request to host, so that a count of zero afterwards
// means no attempt and not a watch that sees nothing.
func watchEgress(t *testing.T, host string) *egressWatch {
	t.Helper()
	w := &egressWatch{}
	resolver, transport := net.DefaultResolver, http.DefaultTransport
	t.Cleanup(func() { net.DefaultResolver, http.DefaultTransport = resolver, transport })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
		w.add("resolve " + network)
		return nil, errors.New("egress refused")
	}}
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		w.add("request " + r.URL.Host)
		return nil, errors.New("egress refused")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, "443")); err == nil {
		_ = conn.Close()
		t.Fatal("the egress watch let a dial through")
	}
	dialed := w.count()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the egress watch let a request through")
	}
	if dialed == 0 || w.count() == dialed {
		t.Fatalf("the egress watch is blind: %d look-ups, %d requests", dialed, w.count()-dialed)
	}
	w.mu.Lock()
	w.seen = nil
	w.mu.Unlock()
	return w
}

// snapshot returns every file below dir with its content and mode.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	out := map[string]string{}
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := fs.ReadFile(root.FS(), path)
		out[path] = info.Mode().String() + " " + string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// compact returns the compact form of a JSON body; a request without body stays empty.
func compact(t *testing.T, raw []byte) string {
	t.Helper()
	if len(raw) == 0 {
		return ""
	}
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestDryRunShowMatchesRealSync (SEC-153): the requests printed by the dry run are exactly those
// a real sync of the same state sends next: the membership and bundle fetches by method and path,
// the event batches after the redaction and path re-checks, and the device-state report, body for
// body. The dry run makes no connection, logs no record and changes no file of the home.
func TestDryRunShowMatchesRealSync(t *testing.T) {
	example, err := os.ReadFile(examples + "state.request.json")
	if err != nil {
		t.Fatal(err)
	}
	h := newUploadHome(t, "")
	h.report = func(context.Context) (DeviceState, error) {
		var s DeviceState
		return s, json.Unmarshal(example, &s)
	}
	now := epoch().Add(48 * time.Hour)
	h.decision(now.Add(-2*time.Hour), "", "interactive", "default", "")
	h.decision(now.Add(-time.Hour), "", "unattended", "bypassPermissions", "")
	// A record that still carries the home directory of the default identity: withheld.
	call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: "shell", SessionModeSource: "default", Summary: "ls", CWD: "/home/acme-tester/old"}
	d := schema.Decision{Decision: "auto", Enforced: true, Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state only.", MatchedRules: []schema.MatchedRule{}, PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", ActionFingerprint: "sha256:" + strings.Repeat("0", 64)}
	rec, err := event.NewDecision(h.env(now.Add(-time.Minute), ""), call, d, event.Resolved{Resolution: "none", DurationMS: 9})
	if err != nil {
		t.Fatal(err)
	}
	h.appendRecord(rec)
	h.decision(now.Add(-time.Second), "", "interactive", "default", "")

	h.now = now
	cfg := h.config("timer")
	cfg.ChainID, cfg.State = uploadChain, h.report
	cfg.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("the dry run used the transport of a real sync")
		return nil, errors.New("no route to Control")
	})
	cfg.Log = func(context.Context, func(event.Envelope) (event.Record, error)) error {
		t.Error("the dry run appended a record to the event log")
		return nil
	}
	device, err := ReadDevice(t.Context(), h.home)
	if err != nil {
		t.Fatal(err)
	}
	control, err := url.Parse(device.ControlURL)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, h.home)
	egress := watchEgress(t, control.Hostname())
	printed, err := DryRun(t.Context(), cfg)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if n := egress.count(); n != 0 {
		t.Errorf("the dry run tried to reach the network %d times, want none", n)
	}
	if diff := cmp.Diff(before, snapshot(t, h.home)); diff != "" {
		t.Errorf("the dry run changed the home (-before +after):\n%s", diff)
	}
	if !bytes.HasSuffix(printed, []byte("\n")) || bytes.Count(printed, []byte("\n")) != 1 {
		t.Error("the dry run does not print one JSON document on one line")
	}
	var shown struct {
		Requests []shownRequest `json:"requests"`
	}
	dec := json.NewDecoder(bytes.NewReader(printed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&shown); err != nil {
		t.Fatalf("printed output: %v", err)
	}

	sent := &recordingTransport{inner: h.control}
	h.configure = func(c *SyncConfig) { c.Transport = sent }
	if err := h.run("timer", now); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	normal := func(list []shownRequest) []shownRequest {
		out := make([]shownRequest, 0, len(list))
		for _, r := range list {
			out = append(out, shownRequest{Method: r.Method, Path: r.Path, Body: json.RawMessage(compact(t, r.Body))})
		}
		return out
	}
	want, got := normal(sent.seen), normal(shown.Requests)
	if diff := cmp.Diff(want, got, cmp.Transformer("text", func(b json.RawMessage) string { return string(b) })); diff != "" {
		t.Errorf("printed requests differ from the real sync (-sync +dry run):\n%s", diff)
	}
	var paths []string
	for _, r := range want {
		paths = append(paths, r.Method+" "+r.Path)
	}
	if diff := cmp.Diff([]string{"GET /v1/device/membership", "GET /v1/device/bundle", "POST /v1/device/events", "POST /v1/device/state"}, paths); diff != "" {
		t.Errorf("the compared run does not cover every request kind (-want +got):\n%s", diff)
	}
	if len(want) == 4 && (!bytes.Contains(want[2].Body, []byte(`"reason":"path_recheck"`)) || bytes.Contains(want[2].Body, []byte("acme-tester"))) {
		t.Error("the compared batch does not show the path re-check")
	}
}

// TestDryRunFollowsBundleSchedule (SEC-153): the dry run decides by the rule of a real sync whether
// the bundle is due. With both documents held, a timer run a minute after the last bundle check
// asks for the membership only, and the dry run lists just that.
func TestDryRunFollowsBundleSchedule(t *testing.T) {
	vs := syncVectors(t)
	now := at(t, vs["BV-01"].Now)
	for _, tc := range []struct {
		name, reason string
		since        time.Duration
		want         []string
	}{
		{"timer run inside the interval", "timer", time.Minute, []string{"GET /v1/device/membership"}},
		{"timer run after the interval", "timer", time.Hour, []string{"GET /v1/device/membership", "GET /v1/device/bundle"}},
		{"manual run inside the interval", "manual", time.Minute, []string{"GET /v1/device/membership", "GET /v1/device/bundle"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUploadHome(t, `{"last_bundle_check_at":"`+now.Add(-tc.since).Format(syncStamp)+`"}`)
			for name, data := range map[string][]byte{membershipFile: vs["BV-04"].Envelope, bundleFile: vs["BV-01"].Envelope} {
				if err := os.WriteFile(filepath.Join(h.home, name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			h.now = now
			printed, err := DryRun(t.Context(), h.config(tc.reason))
			if err != nil {
				t.Fatalf("DryRun: %v", err)
			}
			var shown struct {
				Requests []shownRequest `json:"requests"`
			}
			if err := json.Unmarshal(printed, &shown); err != nil {
				t.Fatal(err)
			}
			sent := &recordingTransport{inner: h.control}
			h.configure = func(c *SyncConfig) { c.Transport = sent }
			if err := h.run(tc.reason, now); err != nil {
				t.Fatalf("Sync: %v", err)
			}
			lines := func(list []shownRequest) []string {
				var out []string
				for _, r := range list {
					out = append(out, r.Method+" "+r.Path)
				}
				return out
			}
			if diff := cmp.Diff(tc.want, lines(sent.seen)); diff != "" {
				t.Errorf("requests of the real sync (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(lines(sent.seen), lines(shown.Requests)); diff != "" {
				t.Errorf("the dry run differs from the real sync (-sync +dry run):\n%s", diff)
			}
		})
	}
}

// TestDryRunHonoursBackoff: inside the back-off window of an automatic run the next sync sends
// nothing, so the dry run prints no request.
func TestDryRunHonoursBackoff(t *testing.T) {
	h := newUploadHome(t, `{"backoff":{"failures":1,"next_attempt_at":"2026-11-03T00:10:00.000Z"}}`)
	now := epoch().Add(48 * time.Hour)
	h.decision(now, "", "interactive", "default", "")
	h.now = now
	cfg := h.config("timer")
	cfg.ChainID = uploadChain
	printed, err := DryRun(t.Context(), cfg)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if got := string(printed); got != `{"requests":[]}`+"\n" {
		t.Errorf("printed %q, want no request", got)
	}
}
