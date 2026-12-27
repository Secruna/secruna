// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	vectorFile   = "../../testdata/conformance/bundle-verify.jsonl"
	vectorOrg    = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"
	vectorDevice = "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	kidPinned    = vectorOrg + "-bundle-7"
	kidNext      = vectorOrg + "-bundle-8"
	kidStranger  = vectorOrg + "-bundle-9"
	stampLayout  = "2006-01-02T15:04:05.000Z"
)

// syncVector is one line of the shared bundle verification vectors.
type syncVector struct {
	ID           string          `json:"id"`
	KeySet       json.RawMessage `json:"keyset"`
	Envelope     json.RawMessage `json:"envelope"`
	ExpectedType string          `json:"expected_type"`
	Padding      int             `json:"envelope_padding"`
	Held         *bundle.Bundle  `json:"held"`
	Now          string          `json:"now"`
	Expect       struct {
		Rejection string `json:"rejection"`
	} `json:"expect"`
}

func syncVectors(t *testing.T) map[string]syncVector {
	t.Helper()
	f, err := os.Open(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]syncVector{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var v syncVector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if v.ID != "" {
			out[v.ID] = v
		}
	}
	if err := sc.Err(); err != nil || len(out) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	return out
}

// confKey is the conformance key of kid: its seed is the SHA-256 of a public label.
func confKey(kid string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("secruna-bundle-conformance-vector-key " + kid))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sealWith(t *testing.T, kid, payloadType string, v any) []byte {
	t.Helper()
	payload, ok := v.([]byte)
	if !ok {
		var err error
		if payload, err = canon.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	signer, err := sign.NewEd25519Signer(kid, confKey(kid))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.Seal(context.Background(), signer, payloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func keySetOf(t *testing.T, kids ...string) []byte {
	t.Helper()
	ks := bundle.KeySet{Schema: bundle.KeySetSchema, OrgID: vectorOrg, IssuedAt: "2026-11-01T00:00:00.000Z", Note: "Conformance vector keys, derived from public labels."}
	for _, kid := range kids {
		pub, _ := confKey(kid).Public().(ed25519.PublicKey)
		ks.Keys = append(ks.Keys, bundle.Key{Kid: kid, Alg: "ed25519", Purpose: "bundle", PublicKey: base64.StdEncoding.EncodeToString(pub), NotBefore: "2026-11-01T00:00:00.000Z", NotAfter: "2027-11-01T00:00:00.000Z"})
	}
	raw, err := canon.Marshal(ks)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func payloadOf[T any](t *testing.T, env []byte) *T {
	t.Helper()
	var e struct{ Payload []byte }
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	var v T
	if err := json.Unmarshal(e.Payload, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

// heldBundleVersion is the version of the bundle a device holds before a sync.
const heldBundleVersion = 11

// heldBundle is the bundle of BV-01 with the held version, signed by the pinned key.
func heldBundle(t *testing.T, vs map[string]syncVector) []byte {
	t.Helper()
	b := payloadOf[bundle.Bundle](t, vs["BV-01"].Envelope)
	b.BundleVersion = heldBundleVersion
	return sealWith(t, kidPinned, bundle.BundlePayloadType, b)
}

type reply struct {
	status int
	header http.Header
	body   []byte
	err    error
}

// fakeControl serves the device endpoints from a function and records each request.
type fakeControl struct {
	mu       sync.Mutex
	serve    func(path string) reply
	requests []string
}

func (f *fakeControl) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("If-None-Match"))
	serve := f.serve
	f.mu.Unlock()
	rep := serve(r.URL.Path)
	if rep.err != nil {
		return nil, rep.err
	}
	if rep.header == nil {
		rep.header = http.Header{}
	}
	return &http.Response{StatusCode: rep.status, Header: rep.header, Body: io.NopCloser(bytes.NewReader(rep.body)), Request: r}, nil
}

func (f *fakeControl) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func ok200(body []byte) reply {
	digest := sha256.Sum256(body)
	return reply{status: 200, body: body, header: http.Header{"Etag": {fmt.Sprintf("%q", fmt.Sprintf("%x", digest[:8]))}}}
}

func notModified() reply { return reply{status: 304} }

type logged struct {
	Type, Rejection, Previous, Hash, Code string
	Version                               int
}

// syncHome is an enrolled home with the pinned key set and the held documents (nil: none).
type syncHome struct {
	t      *testing.T
	home   string
	now    time.Time
	fake   *fakeControl
	logs   []logged
	jitter float64
	flush  int
	house  int
}

func newSyncHome(t *testing.T, keyset, membership, bundleEnv []byte, state string) *syncHome {
	t.Helper()
	home := t.TempDir()
	pub, _ := testKey().Public().(ed25519.PublicKey)
	d := Device{Schema: "secruna.device/v1", DeviceID: vectorDevice, OrgID: vectorOrg, OrgName: "acme", User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub), Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z"}
	if err := SaveDevice(t.Context(), home, d); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"control/membership.dsse.json": membership, "control/bundle.dsse.json": bundleEnv, "state/sync.json": []byte(state)} {
		if len(data) > 0 {
			if err := os.WriteFile(filepath.Join(home, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &syncHome{t: t, home: home, fake: &fakeControl{}}
}

func (h *syncHome) config(reason string) SyncConfig {
	return SyncConfig{
		Home: h.home, Version: "0.1.0", OS: "linux", Arch: "amd64", Reason: reason, GuardVersion: "0.1.0",
		UserHome: "/home/acme-tester", UserName: "acme-tester",
		Now:       func() time.Time { return h.now },
		Jitter:    func() float64 { return h.jitter },
		Key:       func(context.Context) (ed25519.PrivateKey, error) { return testKey(), nil },
		Transport: h.fake,
		Log: func(_ context.Context, build func(event.Envelope) (event.Record, error)) error {
			r, err := build(event.Envelope{ID: "evt_0000000000000000000000000a", TS: h.now, Version: "0.1.0"})
			if err != nil {
				return err
			}
			l := logged{Type: r.Type}
			if r.Error != nil {
				l.Code = r.Error.Code
			}
			if r.Lifecycle != nil {
				l.Rejection, l.Previous, l.Hash = r.Lifecycle.Rejection, r.Lifecycle.PreviousPolicyHash, r.Lifecycle.PolicyHash
				if r.Lifecycle.BundleVersion != nil {
					l.Version = *r.Lifecycle.BundleVersion
				}
			}
			h.logs = append(h.logs, l)
			return nil
		},
		Compile: func(_ context.Context, held Held) (string, error) {
			return policy.Digest(fmt.Appendf(nil, "%s %s %d", held.Stage.OrgPolicy.SHA256, held.Stage.Mode, held.Bundle.BundleVersion)), nil
		},
		FlushLog:     func(context.Context) error { h.flush++; return nil },
		Housekeeping: func(context.Context) error { h.house++; return nil },
	}
}

func (h *syncHome) sync(reason string, at time.Time, serve func(string) reply) error {
	h.now = at
	h.fake.serve = serve
	return Sync(h.t.Context(), h.config(reason))
}

func (h *syncHome) file(name string) []byte {
	raw, err := os.ReadFile(filepath.Join(h.home, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.t.Fatal(err)
	}
	return raw
}

type syncJSON struct {
	MembershipEtag  string `json:"membership_etag"`
	BundleEtag      string `json:"bundle_etag"`
	LastBundleCheck string `json:"last_bundle_check_at"`
	BundleFetchedAt string `json:"bundle_fetched_at"`
	PolicyHash      string `json:"policy_hash"`
	LastSuccessAt   string `json:"last_success_at"`
	MembershipAt    string `json:"last_membership_success_at"`
	Backoff         struct {
		Failures      int    `json:"failures"`
		NextAttemptAt string `json:"next_attempt_at"`
	} `json:"backoff"`
	LastError *string `json:"last_error"`
	Offset    int64   `json:"server_time_offset_ms"`
	Uploaded  int64   `json:"uploaded_through_seq"`
}

func (h *syncHome) state() syncJSON {
	var s syncJSON
	if err := json.Unmarshal(h.file("state/sync.json"), &s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func serveBoth(membership, bundleReply reply) func(string) reply {
	return func(path string) reply {
		if path == "/v1/device/membership" {
			return membership
		}
		return bundleReply
	}
}

// TestSyncConformanceRejections serves each rejection vector of the shared bundle vectors (policy-language C.5)
// from a fake Control: the held documents stay in force, one guard.bundle.rejected carries the value, and
// last_error is set (SEC-42).
func TestSyncConformanceRejections(t *testing.T) {
	vs := syncVectors(t)
	seen := map[string]bool{}
	for _, id := range []string{"BV-10", "BV-11", "BV-12", "BV-13", "BV-14", "BV-15", "BV-16", "BV-17", "BV-18", "BV-19", "BV-20"} {
		v := vs[id]
		t.Run(id+" "+v.Expect.Rejection, func(t *testing.T) {
			if v.Expect.Rejection == "" {
				t.Fatal("not a rejection vector")
			}
			seen[v.Expect.Rejection] = true
			held := heldBundle(t, vs)
			if v.Held != nil {
				held = sealWith(t, kidPinned, bundle.BundlePayloadType, v.Held)
			}
			membership := []byte(vs["BV-04"].Envelope)
			h := newSyncHome(t, v.KeySet, membership, held, "")
			served := append([]byte(v.Envelope), bytes.Repeat([]byte(" "), v.Padding)...)
			serve := serveBoth(ok200(membership), ok200(served))
			if v.ExpectedType == bundle.MembershipPayloadType {
				serve = serveBoth(ok200(served), notModified())
			}
			err := h.sync("manual", at(t, v.Now), serve)
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync = %v, want ErrRejected", err)
			}
			want := []logged{{Type: string(event.TypeBundleRejected), Rejection: v.Expect.Rejection}}
			if diff := cmp.Diff(want, h.logs); diff != "" {
				t.Fatalf("events (-want +got):\n%s", diff)
			}
			if !bytes.Equal(h.file("control/bundle.dsse.json"), held) || !bytes.Equal(h.file("control/membership.dsse.json"), membership) {
				t.Fatal("a rejected document replaced the held one")
			}
			if s := h.state(); s.LastError == nil || !strings.Contains(*s.LastError, v.Expect.Rejection) {
				t.Fatalf("last_error = %v", s.LastError)
			}
			if s := h.state(); s.LastSuccessAt != "" {
				t.Fatalf("a rejected run recorded last_success_at %s", s.LastSuccessAt)
			}
		})
	}
	for _, r := range []bundle.Rejection{bundle.SchemaInvalid, bundle.TooLarge, bundle.UnknownKey, bundle.SignatureInvalid, bundle.OrgMismatch, bundle.DeviceMismatch, bundle.MembershipExpired, bundle.Rollback, bundle.HashMismatch, bundle.UnsupportedVersion, bundle.PolicyInvalid} {
		if !seen[string(r)] {
			t.Errorf("rejection value %s is not exercised", r)
		}
	}
}

// TestSyncAcceptsNewBundle replaces the held bundle with a valid higher version, records the fetch time and logs
// guard.policy.updated with both hashes.
func TestSyncAcceptsNewBundle(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	held := heldBundle(t, vs)
	membership := []byte(vs["BV-04"].Envelope)
	h := newSyncHome(t, v.KeySet, membership, held, "")
	now := at(t, v.Now)
	if err := h.sync("timer", now, serveBoth(notModified(), ok200(v.Envelope))); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.file("control/bundle.dsse.json"), v.Envelope) {
		t.Fatal("the verified bundle was not written")
	}
	s := h.state()
	if s.BundleFetchedAt != now.Format(stampLayout) || s.LastError != nil || s.BundleEtag == "" || s.PolicyHash == "" {
		t.Fatalf("sync.json = %+v", s)
	}
	if len(h.logs) != 1 || h.logs[0].Type != string(event.TypePolicyUpdated) || h.logs[0].Version != 12 || h.logs[0].Hash != s.PolicyHash || h.logs[0].Previous == s.PolicyHash {
		t.Fatalf("events = %+v", h.logs)
	}
	if h.flush != 1 || h.house != 1 {
		t.Fatalf("flush=%d housekeeping=%d", h.flush, h.house)
	}
	held2, err := ReadHeld(t.Context(), h.home)
	if err != nil || held2.Bundle == nil || held2.Bundle.BundleVersion != 12 || held2.Stage == nil || held2.Stage.Mode != "enforce" || held2.BundleFetchedAt != s.BundleFetchedAt {
		t.Fatalf("ReadHeld = %+v, %v", held2, err)
	}
	// The same bundle again (equal version, identical bytes) changes nothing and logs nothing.
	h.logs = nil
	if err := h.sync("manual", now.Add(time.Minute), serveBoth(notModified(), ok200(v.Envelope))); err != nil || len(h.logs) != 0 {
		t.Fatalf("Sync = %v, events = %+v", err, h.logs)
	}
}

// TestSyncConditionalFetch sends If-None-Match for a membership valid for more than an hour, fetches the bundle
// only when due, and fetches the membership unconditionally when it is valid for less than an hour.
func TestSyncConditionalFetch(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	membership := []byte(vs["BV-04"].Envelope)
	state := `{"membership_etag":"\"m1\"","bundle_etag":"\"b1\"","last_bundle_check_at":"2026-11-22T14:59:00.000Z","uploaded_through_seq":7,"server_time_offset_ms":0}`
	h := newSyncHome(t, v.KeySet, membership, v.Envelope, state)
	now := at(t, v.Now)
	if err := h.sync("timer", now, serveBoth(notModified(), notModified())); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{`GET /v1/device/membership "m1"`}, h.fake.seen()); diff != "" {
		t.Fatalf("requests (-want +got):\n%s", diff)
	}
	// A 304 confirms the held membership: the clock of policy.max_age_hours moves on.
	if s := h.state(); s.MembershipAt != now.Format(stampLayout) {
		t.Fatalf("last_membership_success_at after a 304 = %q", s.MembershipAt)
	}
	if err := h.sync("timer", now.Add(301*time.Second), serveBoth(notModified(), notModified())); err != nil {
		t.Fatal(err)
	}
	want := []string{`GET /v1/device/membership "m1"`, `GET /v1/device/membership "m1"`, `GET /v1/device/bundle "b1"`}
	if diff := cmp.Diff(want, h.fake.seen()); diff != "" {
		t.Fatalf("requests (-want +got):\n%s", diff)
	}
	if s := h.state(); s.Uploaded != 7 || s.LastBundleCheck != now.Add(301*time.Second).Format(stampLayout) {
		t.Fatalf("sync.json = %+v", s)
	}
	// session_start forces the bundle; 50 minutes before valid_until the membership is fetched unconditionally.
	late := at(t, "2026-11-23T13:41:06Z")
	if err := h.sync("session_start", late, serveBoth(ok200(membership), notModified())); err != nil {
		t.Fatal(err)
	}
	got := h.fake.seen()[3:]
	if diff := cmp.Diff([]string{`GET /v1/device/membership `, `GET /v1/device/bundle "b1"`}, got); diff != "" {
		t.Fatalf("requests (-want +got):\n%s", diff)
	}
	if len(h.logs) != 0 {
		t.Fatalf("events = %+v", h.logs)
	}
}

// TestSyncKeyRotation replaces the pinned key set with one a pinned key signed, and refuses one signed by a key
// the pinned set does not list (SEC-44).
func TestSyncKeyRotation(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	membership := []byte(vs["BV-04"].Envelope)
	now := at(t, v.Now)
	pinned := func(h *syncHome) []byte {
		d, err := ReadDevice(t.Context(), h.home)
		if err != nil {
			t.Fatal(err)
		}
		return d.Keyset
	}

	h := newSyncHome(t, v.KeySet, membership, v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	rotation := []byte(vs["BV-05"].Envelope)
	if err := h.sync("timer", now, serveBoth(ok200(rotation), notModified())); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(pinned(h), []byte(kidNext)) || !bytes.Equal(h.file("control/membership.dsse.json"), rotation) {
		t.Fatal("a key set signed by the pinned key did not replace the pinned set")
	}

	// A rotation that drops the key of the held documents: the next run still reaches Control and takes
	// documents signed by the new key.
	h = newSyncHome(t, v.KeySet, membership, v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	m := payloadOf[bundle.Membership](t, membership)
	m.KeySet = sealWith(t, kidPinned, sign.KeySetPayloadType, keySetOf(t, kidNext))
	if err := h.sync("timer", now, serveBoth(ok200(sealWith(t, kidPinned, bundle.MembershipPayloadType, m)), notModified())); err != nil {
		t.Fatal(err)
	}
	m.KeySet = nil
	b := payloadOf[bundle.Bundle](t, v.Envelope)
	b.BundleVersion = 13
	nextMembership, nextBundle := sealWith(t, kidNext, bundle.MembershipPayloadType, m), sealWith(t, kidNext, bundle.BundlePayloadType, b)
	if err := h.sync("timer", now.Add(time.Minute), serveBoth(ok200(nextMembership), ok200(nextBundle))); err != nil {
		t.Fatalf("Sync after the rotation = %v", err)
	}
	if !bytes.Equal(h.file("control/bundle.dsse.json"), nextBundle) || !bytes.Equal(h.file("control/membership.dsse.json"), nextMembership) {
		t.Fatal("the documents signed by the new key were not taken after the rotation")
	}

	h = newSyncHome(t, v.KeySet, membership, v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	m = payloadOf[bundle.Membership](t, membership)
	m.KeySet = sealWith(t, kidStranger, sign.KeySetPayloadType, keySetOf(t, kidPinned, kidNext))
	stranger := sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
	if err := h.sync("timer", now, serveBoth(ok200(stranger), notModified())); !errors.Is(err, ErrRejected) {
		t.Fatalf("Sync = %v", err)
	}
	if bytes.Contains(pinned(h), []byte(kidNext)) || !bytes.Equal(h.file("control/membership.dsse.json"), membership) {
		t.Fatal("a key set signed by an unknown key changed the pinned set")
	}
	if len(h.logs) != 1 || h.logs[0].Rejection != string(bundle.UnknownKey) {
		t.Fatalf("events = %+v", h.logs)
	}
}

// TestSyncBackoff ends a failed run with min(30 min, 30 s x 2^(failures-1)) x U(0.5, 1.0), or Retry-After when
// larger, skips the network while the back-off runs unless the reason is manual, and resets on success.
func TestSyncBackoff(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	t0 := at(t, v.Now)
	unavailable := serveBoth(reply{status: 503}, reply{status: 503})
	step := func(reason string, offset time.Duration, serve func(string) reply, failures int, next time.Duration, requests int) {
		t.Helper()
		before := len(h.fake.seen())
		err := h.sync(reason, t0.Add(offset), serve)
		s := h.state()
		wantNext := ""
		if failures > 0 {
			wantNext = t0.Add(next).Format(stampLayout)
		}
		if s.Backoff.Failures != failures || s.Backoff.NextAttemptAt != wantNext || len(h.fake.seen())-before != requests {
			t.Fatalf("%s at +%s: err=%v backoff=%+v requests=%d", reason, offset, err, s.Backoff, len(h.fake.seen())-before)
		}
		if (failures > 0) != (s.LastError != nil) {
			t.Fatalf("last_error = %v", s.LastError)
		}
	}
	step("timer", 0, unavailable, 1, 15*time.Second, 1)               // 30 s x 0.5
	step("timer", 5*time.Second, unavailable, 1, 15*time.Second, 0)   // back-off running: no request
	step("manual", 5*time.Second, unavailable, 2, 35*time.Second, 1)  // manual ignores it: 60 s x 0.5
	h.jitter = 1                                                      // U(0.5, 1.0) at its upper end
	step("timer", 40*time.Second, unavailable, 3, 160*time.Second, 1) // 120 s x 1.0
	retry := serveBoth(reply{status: 429, header: http.Header{"Retry-After": {"600"}}}, notModified())
	step("timer", 200*time.Second, retry, 4, 800*time.Second, 1)                     // Retry-After 600 s > 240 s
	step("timer", 900*time.Second, serveBoth(notModified(), notModified()), 0, 0, 2) // membership and the due bundle
	if h.house != 6 {
		t.Fatalf("housekeeping ran %d times, want every run", h.house)
	}

	capped := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"backoff":{"failures":20,"next_attempt_at":"2026-11-22T14:00:00.000Z"}}`)
	capped.jitter = 0
	if err := capped.sync("timer", t0, unavailable); err == nil {
		t.Fatal("a failed run reported success")
	}
	if s := capped.state(); s.Backoff.Failures != 21 || s.Backoff.NextAttemptAt != t0.Add(15*time.Minute).Format(stampLayout) {
		t.Fatalf("capped back-off = %+v", s.Backoff)
	}
}

// TestSyncLock lets one sync do the work while another, started at the same time, returns ErrSyncBusy at once
// without a request.
func TestSyncLock(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	h.now = at(t, v.Now)

	lock, err := fslock.Acquire(t.Context(), filepath.Join(h.home, "state", "sync.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	h.fake.serve = serveBoth(notModified(), notModified())
	if err := Sync(t.Context(), h.config("manual")); !errors.Is(err, ErrSyncBusy) || len(h.fake.seen()) != 0 {
		t.Fatalf("Sync under a held lock = %v, requests %v", err, h.fake.seen())
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.fake.serve = func(string) reply {
		once.Do(func() { close(entered) })
		<-release
		return notModified()
	}
	first := make(chan error, 1)
	go func() { first <- Sync(context.Background(), h.config("manual")) }()
	<-entered
	second := Sync(t.Context(), h.config("manual"))
	close(release)
	if err := <-first; err != nil || !errors.Is(second, ErrSyncBusy) {
		t.Fatalf("first = %v, second = %v", err, second)
	}
	if n := len(h.fake.seen()); n != 2 { // the first run's membership and bundle requests only
		t.Fatalf("requests = %v", h.fake.seen())
	}
}

// TestSyncDeadline ends a run that Control holds open at the self-deadline and records the failure. It runs on the
// synthetic clock of synctest, so the load of the machine cannot change its result.
func TestSyncDeadline(t *testing.T) {
	if DefaultSyncDeadline != 120*time.Second {
		t.Fatalf("self-deadline %s, want 120 s", DefaultSyncDeadline)
	}
	vs := syncVectors(t)
	v := vs["BV-01"]
	synctest.Test(t, func(t *testing.T) {
		h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, "")
		h.now = at(t, v.Now)
		cfg := h.config("manual")
		cfg.Deadline = 10 * time.Second // below the 30 seconds of one request, so that only the self-deadline ends it
		held := false
		cfg.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			held = true
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		start := time.Now()
		if err := Sync(t.Context(), cfg); err == nil {
			t.Fatal("a run past its deadline reported success")
		}
		if took := time.Since(start); !held || took != cfg.Deadline {
			t.Fatalf("request held = %v, run ended after %s; want %s", held, took, cfg.Deadline)
		}
		if s := h.state(); s.Backoff.Failures != 1 || s.LastError == nil {
			t.Fatalf("sync.json = %+v", s)
		}
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestSyncCompileFailureKeepsHeld verifies a valid new bundle whose effective policy does not compile: the held
// bundle stays in force, last_error is policy.compile, no guard.policy.updated is logged and the run fails.
func TestSyncCompileFailureKeepsHeld(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	held := heldBundle(t, vs)
	h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), held, "")
	h.now = at(t, v.Now)
	h.fake.serve = serveBoth(notModified(), ok200(v.Envelope))
	cfg := h.config("timer")
	cfg.Compile = func(context.Context, Held) (string, error) { return "", errors.New("does not compile") }
	if err := Sync(t.Context(), cfg); !errors.Is(err, ErrRejected) {
		t.Fatalf("Sync = %v, want ErrRejected", err)
	}
	if !bytes.Equal(h.file("control/bundle.dsse.json"), held) {
		t.Fatal("a bundle that does not compile replaced the held one")
	}
	if s := h.state(); s.LastError == nil || *s.LastError != "policy.compile" || s.PolicyHash != "" || s.BundleFetchedAt != "" {
		t.Fatalf("sync.json = %+v", s)
	}
	if len(h.logs) != 0 {
		t.Fatalf("events = %+v", h.logs)
	}
}

// TestSyncRecoversFromRetiredKey holds documents signed by a key the pinned set no longer lists (a retired or
// revoked key, policy-language C.7): sync still fetches, accepts a higher bundle signed by a pinned key, and keeps
// the held version as the floor against a rollback (SEC-43, SEC-44).
func TestSyncRecoversFromRetiredKey(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	m := payloadOf[bundle.Membership](t, vs["BV-04"].Envelope)
	membership := sealWith(t, kidNext, bundle.MembershipPayloadType, m)
	signed := func(version int64) []byte {
		b := payloadOf[bundle.Bundle](t, v.Envelope)
		b.BundleVersion = version
		return sealWith(t, kidNext, bundle.BundlePayloadType, b)
	}

	h := newSyncHome(t, keySetOf(t, kidNext), []byte(vs["BV-04"].Envelope), heldBundle(t, vs), "")
	if err := h.sync("timer", now, serveBoth(ok200(membership), ok200(signed(10)))); !errors.Is(err, ErrRejected) {
		t.Fatalf("Sync of a lower version = %v, want ErrRejected", err)
	}
	if len(h.logs) != 1 || h.logs[0].Rejection != string(bundle.Rollback) {
		t.Fatalf("events = %+v", h.logs)
	}
	h.logs = nil
	next := signed(12)
	if err := h.sync("manual", now.Add(time.Minute), serveBoth(ok200(membership), ok200(next))); err != nil {
		t.Fatalf("Sync after the key was retired = %v", err)
	}
	if !bytes.Equal(h.file("control/bundle.dsse.json"), next) || len(h.logs) != 1 || h.logs[0].Type != string(event.TypePolicyUpdated) {
		t.Fatalf("bundle not replaced; events = %+v", h.logs)
	}
	if held, err := ReadHeld(t.Context(), h.home); err != nil || held.Bundle == nil || held.Bundle.BundleVersion != 12 {
		t.Fatalf("ReadHeld = %+v, %v", held, err)
	}
}

// TestSyncReplacesBadHeldDocument holds a corrupted document, or one of another organisation or device signed by
// a pinned key: it is not in force, and sync fetches and writes fresh documents instead of failing before Control.
func TestSyncReplacesBadHeldDocument(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	membership := []byte(vs["BV-04"].Envelope)
	foreignBundle := payloadOf[bundle.Bundle](t, v.Envelope)
	foreignBundle.OrgID, foreignBundle.BundleVersion = "org_01jcz8p4m2n6q8r0s2t4v6w8x1", heldBundleVersion
	foreignMembership := payloadOf[bundle.Membership](t, membership)
	foreignMembership.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9y"
	for _, tc := range []struct {
		name               string
		membership, bundle []byte
	}{
		{"corrupted bundle", membership, []byte("{not a bundle")},
		{"corrupted membership", []byte("\x00"), heldBundle(t, vs)},
		{"bundle of another organisation", membership, sealWith(t, kidPinned, bundle.BundlePayloadType, foreignBundle)},
		{"membership of another device", sealWith(t, kidPinned, bundle.MembershipPayloadType, foreignMembership), heldBundle(t, vs)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, v.KeySet, tc.membership, tc.bundle, "")
			if _, err := ReadHeld(t.Context(), h.home); err == nil {
				t.Fatal("ReadHeld accepted the bad held document")
			}
			if err := h.sync("timer", at(t, v.Now), serveBoth(ok200(membership), ok200(v.Envelope))); err != nil {
				t.Fatalf("Sync = %v", err)
			}
			if !bytes.Equal(h.file("control/bundle.dsse.json"), v.Envelope) || !bytes.Equal(h.file("control/membership.dsse.json"), membership) {
				t.Fatal("the bad held document was not replaced")
			}
			if held, err := ReadHeld(t.Context(), h.home); err != nil || held.Bundle == nil || held.Bundle.BundleVersion != 12 {
				t.Fatalf("ReadHeld = %+v, %v", held, err)
			}
		})
	}
}

// TestSyncStatusFailures covers the remaining answers of guard-runtime §14.4: another 4xx is logged as guard.error
// and retried with back-off, a Retry-After date is honoured, and 403 device.revoked stops without back-off.
func TestSyncStatusFailures(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	newHome := func() *syncHome {
		return newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
	}

	h := newHome()
	if err := h.sync("timer", now, serveBoth(reply{status: 404, body: []byte("not here")}, notModified())); err == nil {
		t.Fatal("a 404 reported success")
	}
	if diff := cmp.Diff([]logged{{Type: string(event.TypeError), Code: "sync.http_404"}}, h.logs); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	if s := h.state(); s.Backoff.Failures != 1 || s.LastError == nil || *s.LastError != "sync.http_404" || s.LastSuccessAt != "" {
		t.Fatalf("sync.json = %+v", s)
	}

	h = newHome()
	later := http.Header{"Retry-After": {now.Add(10 * time.Minute).Format(http.TimeFormat)}}
	if err := h.sync("timer", now, serveBoth(reply{status: 503, header: later}, notModified())); err == nil {
		t.Fatal("a 503 reported success")
	}
	if s := h.state(); s.Backoff.NextAttemptAt != now.Add(10*time.Minute).Format(stampLayout) || len(h.logs) != 0 {
		t.Fatalf("back-off after a Retry-After date = %+v, events %+v", s.Backoff, h.logs)
	}

	h = newHome()
	revoked := reply{status: 403, body: []byte(`{"code":"device.revoked"}`)}
	if err := h.sync("timer", now, serveBoth(revoked, notModified())); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Sync = %v, want ErrRevoked", err)
	}
	if s := h.state(); s.LastError == nil || *s.LastError != "sync.revoked" || s.Backoff.Failures != 0 || len(h.logs) != 0 {
		t.Fatalf("sync.json = %+v, events %+v", s, h.logs)
	}
	if err := h.sync("manual", now.Add(time.Minute), serveBoth(notModified(), notModified())); !errors.Is(err, ErrRevoked) || len(h.fake.seen()) != 1 {
		t.Fatalf("Sync of a revoked device = %v, requests %v", err, h.fake.seen())
	}
}

// TestSyncRetryAfter reads Retry-After as seconds and as an HTTP date: at most a day, and a value that is past, not
// positive or unreadable leaves the computed back-off of 15 s in force.
func TestSyncRetryAfter(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	date := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	for _, tc := range []struct {
		name, value string
		want        time.Duration
	}{
		{"seconds", "600", 10 * time.Minute},
		{"seconds at the cap", "86400", 24 * time.Hour},
		{"seconds above the cap", "86401", 24 * time.Hour},
		{"date", date(10 * time.Minute), 10 * time.Minute},
		{"date above the cap", date(48 * time.Hour), 24 * time.Hour},
		{"date in the past", date(-time.Hour), 15 * time.Second},
		{"negative seconds", "-600", 15 * time.Second},
		{"seconds beyond an integer", "99999999999999999999", 15 * time.Second},
		{"unreadable", "tomorrow", 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, v.KeySet, []byte(vs["BV-04"].Envelope), v.Envelope, `{"last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
			unavailable := reply{status: 503, header: http.Header{"Retry-After": {tc.value}}}
			if err := h.sync("timer", now, serveBoth(unavailable, notModified())); err == nil {
				t.Fatal("a 503 reported success")
			}
			if got, want := h.state().Backoff.NextAttemptAt, now.Add(tc.want).Format(stampLayout); got != want {
				t.Errorf("next_attempt_at = %s, want %s", got, want)
			}
		})
	}
}
