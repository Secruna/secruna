// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// Feed selection and staleness (scan-engine §8.8 "Selection and staleness"; FR-1.14, SEC-18). The keys below
// are derived from public labels, exactly as the test key set (pkg/sign/keysets/testkeys): they are test keys, and only
// this test file knows their private halves. The tests run in every build: they hand the certified test keys
// to Select instead of relying on the keys that the build embeds.

const (
	rootKeyID    = "secruna-feed-root-test"
	feedKeyID    = "secruna-feed-test"
	otherKeyID   = "secruna-feed-other-test"
	bundleKeyID  = "secruna-bundle-test"
	revokedKeyID = "secruna-feed-revoked-test"
	revokedAt    = "2026-06-01T00:00:00.000Z"

	embeddedFile = "../../../docs/examples/scan/feed.dsse.json" // signed with the test feed key
	embeddedDate = "2026-11-18T09:00:00.000Z"
	today        = "2026-11-25"
)

func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func rootKey() ed25519.PrivateKey  { return testKey("secruna-feed-root-TEST-ONLY-key-do-not-trust") }
func feedKey() ed25519.PrivateKey  { return testKey("secruna-feed-TEST-ONLY-key-do-not-trust") }
func otherKey() ed25519.PrivateKey { return testKey("secruna-feed-other-TEST-ONLY-key-do-not-trust") }

func revokedKey() ed25519.PrivateKey {
	return testKey("secruna-feed-revoked-TEST-ONLY-key-do-not-trust")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func pae(typ string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(typ), typ, len(payload), payload)
}

// envelope returns the DSSE JSON text of payload with one signature by key under keyID.
func envelope(t *testing.T, typ string, payload []byte, key ed25519.PrivateKey, keyID string) []byte {
	t.Helper()

	raw, err := json.Marshal(map[string]any{
		"payloadType": typ, "payload": b64(payload),
		"signatures": []map[string]string{{"keyid": keyID, "sig": b64(ed25519.Sign(key, pae(typ, payload)))}},
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}

	return raw
}

func pub(k ed25519.PrivateKey) string { p, _ := k.Public().(ed25519.PublicKey); return b64(p) }

// testKeys extends the test key hierarchy with a certified bundle key for wrong-purpose rejection tests and a
// feed key revoked at revokedAt.
func testKeys(t *testing.T) *sign.FeedKeys {
	t.Helper()

	fk, err := certify(t, rootKey())
	if err != nil {
		t.Fatalf("CertifyFeedKeys: %v", err)
	}

	return fk
}

// certify returns the test feed key set, its envelope signed by signer under the kid of the root key.
func certify(t *testing.T, signer ed25519.PrivateKey) (*sign.FeedKeys, error) {
	t.Helper()

	root, err := sign.ParseKeySet(fmt.Appendf(nil, `{"schema":"secruna.keyset/v1","keys":[{"kid":%q,"alg":"ed25519",`+
		`"purpose":"feed-root","public_key":%q,"not_before":"2026-01-01T00:00:00.000Z","not_after":"2030-12-31T23:59:59.999Z"}]}`,
		rootKeyID, pub(rootKey())))
	if err != nil {
		t.Fatalf("root key set: %v", err)
	}

	payload, err := canon.Marshal(map[string]any{
		"schema": "secruna.keyset/v1", "issued_at": "2026-01-01T00:00:00.000Z",
		"keys": []map[string]any{{
			"kid": feedKeyID, "alg": "ed25519", "purpose": "feed", "public_key": pub(feedKey()),
			"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z",
		}, {
			"kid": bundleKeyID, "alg": "ed25519", "purpose": "bundle", "public_key": pub(otherKey()),
			"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z",
		}, {
			"kid": revokedKeyID, "alg": "ed25519", "purpose": "feed", "public_key": pub(revokedKey()),
			"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z", "revoked_at": revokedAt,
		}},
	})
	if err != nil {
		t.Fatalf("feed key set: %v", err)
	}

	env, err := sign.ParseEnvelope(envelope(t, sign.KeySetPayloadType, payload, signer, rootKeyID))
	if err != nil {
		t.Fatalf("feed key set envelope: %v", err)
	}

	return sign.CertifyFeedKeys(root, env)
}

func embedded(t *testing.T) []byte {
	t.Helper()

	data, err := os.ReadFile(embeddedFile)
	if err != nil {
		t.Fatalf("read %s: %v", embeddedFile, err)
	}

	return data
}

// payload returns the canonical payload of the embedded example feed after edit.
func payload(t *testing.T, edit func(doc map[string]any)) []byte {
	t.Helper()

	var env struct {
		Payload []byte `json:"payload"`
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded(t), &env); err != nil || json.Unmarshal(env.Payload, &doc) != nil {
		t.Fatalf("the embedded example feed does not decode: %v", err)
	}

	edit(doc)

	out, err := canon.Marshal(doc)
	if err != nil {
		t.Fatalf("canonical feed: %v", err)
	}

	return out
}

func version(v int, published string) func(map[string]any) {
	return func(doc map[string]any) { doc["feed_version"], doc["published_at"] = v, published }
}

// signedFeed is a feed of the given version, validly signed with the test feed key.
func signedFeed(t *testing.T, v int, published string) []byte {
	t.Helper()
	return envelope(t, sign.FeedPayloadType, payload(t, version(v, published)), feedKey(), feedKeyID)
}

// withLocal returns a SECRUNA_HOME that holds data as feed/feed.dsse.json.
func withLocal(t *testing.T, data []byte) string {
	t.Helper()

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "feed"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(feed.LocalFile)), data, 0o600); err != nil {
		t.Fatal(err)
	}

	return home
}

// state is what the tests compare of a selection.
type state struct {
	Source, PublishedAt string
	Version, Entries    int
	Stale               bool
	Codes               []string
}

func selectFeed(t *testing.T, o feed.Options) state {
	t.Helper()

	s, diags, err := feed.Select(t.Context(), o)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	st := state{Source: s.Source(), PublishedAt: s.PublishedAt(), Version: s.Version(), Entries: s.EntryCount(), Stale: s.Stale()}
	for _, d := range diags {
		if d.Class != "warning" || d.Message == "" || len(d.Message) > 500 {
			t.Errorf("diagnostic %s: class %q, message of %d characters; want a warning with a message", d.Code, d.Class, len(d.Message))
		}

		st.Codes = append(st.Codes, d.Code)
	}

	return st
}

func embeddedState(codes ...string) state {
	return state{Source: feed.SourceEmbedded, PublishedAt: embeddedDate, Version: 3, Entries: 1, Codes: codes}
}

// TestSelectByVersion: a validly signed local feed with a higher feed_version is used as
// "updated"; one with a lower or the same version is not, and is not an error either.
func TestSelectByVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		local []byte // nil: no local file
		want  state
	}{
		{"no local file", nil, embeddedState()},
		{
			"higher version", signedFeed(t, 4, "2026-11-20T10:00:00.000Z"),
			state{Source: feed.SourceUpdated, PublishedAt: "2026-11-20T10:00:00.000Z", Version: 4, Entries: 1},
		},
		{"lower version", signedFeed(t, 2, "2026-11-20T10:00:00.000Z"), embeddedState()},
		{"same version", signedFeed(t, 3, "2026-11-20T10:00:00.000Z"), embeddedState()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			o := feed.Options{Keys: testKeys(t), Embedded: embedded(t), Today: today}
			if tc.local != nil {
				o.Home = withLocal(t, tc.local)
			}

			if diff := cmp.Diff(tc.want, selectFeed(t, o)); diff != "" {
				t.Errorf("selection (-want +got):\n%s", diff)
			}
		})
	}
}

// TestInvalidLocalFeedNeverBecomesActive is the security test of feed selection (SEC-18): a local feed
// with a far higher version that is unsigned, signed by an unknown key, signed wrongly, altered after signing,
// signed by the root key, of another payload type, failing the schema or not a feed at all is ignored with
// feed_invalid, and the embedded feed stays in use. The message never repeats the file.
func TestInvalidLocalFeedNeverBecomesActive(t *testing.T) {
	t.Parallel()

	high := payload(t, version(99, "2026-11-20T10:00:00.000Z"))
	altered := envelope(t, sign.FeedPayloadType, high, feedKey(), feedKeyID)
	altered = bytes.Replace(altered, []byte(b64(high)), []byte(b64(payload(t, version(100, "2026-11-20T10:00:00.000Z")))), 1)

	unsigned, err := json.Marshal(map[string]any{"payloadType": sign.FeedPayloadType, "payload": b64(high), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}

	noEntries := payload(t, func(doc map[string]any) {
		version(99, "2026-11-20T10:00:00.000Z")(doc)
		delete(doc, "entries")
	})

	tests := map[string][]byte{
		"unsigned":                      unsigned,
		"unknown key":                   envelope(t, sign.FeedPayloadType, high, otherKey(), otherKeyID),
		"wrong key under the feed kid":  envelope(t, sign.FeedPayloadType, high, otherKey(), feedKeyID),
		"payload altered after signing": altered,
		"signed by the feed-root key":   envelope(t, sign.FeedPayloadType, high, rootKey(), rootKeyID),
		"another payload type":          envelope(t, sign.KeySetPayloadType, high, feedKey(), feedKeyID),
		"signed but failing the schema": envelope(t, sign.FeedPayloadType, noEntries, feedKey(), feedKeyID),
		"not a feed":                    []byte("SKB-FILE-CONTENT not a feed"),
		"published_at month 13":         signedFeed(t, 99, "2026-13-01T00:00:00.000Z"),
		"too large":                     append([]byte(" "), bytes.Repeat([]byte(" "), 5<<20)...),
	}
	for name, local := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := withLocal(t, local)

			s, diags, err := feed.Select(t.Context(), feed.Options{Keys: testKeys(t), Embedded: embedded(t), Home: home, Today: today})
			if err != nil {
				t.Fatalf("Select: %v", err)
			}

			got := state{Source: s.Source(), PublishedAt: s.PublishedAt(), Version: s.Version(), Entries: s.EntryCount(), Stale: s.Stale()}
			for _, d := range diags {
				got.Codes = append(got.Codes, d.Code)
				if strings.Contains(d.Message, "SKB-FILE-CONTENT") || strings.Contains(d.Message, home) {
					t.Errorf("the diagnostic repeats the file or its path: %q", d.Message)
				}
			}

			if diff := cmp.Diff(embeddedState("feed_invalid"), got); diff != "" {
				t.Errorf("selection (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFeedHostPattern: selection refuses a signed feed whose url_host is not a host name, optionally after "*.".
// Such a condition never matches, so a loaded feed would hide that the entry covers nothing.
func TestFeedHostPattern(t *testing.T) {
	t.Parallel()

	for host, valid := range map[string]bool{
		"evil.example": true, "*.evil.example": true, "*evil.example": false, "a.*.example": false,
		"*": false, "*.": false, "": false, "evil.example.": false, "EVIL.example": false,
	} {
		local := envelope(t, sign.FeedPayloadType, payload(t, func(doc map[string]any) {
			version(99, "2026-11-20T10:00:00.000Z")(doc)

			entries, _ := doc["entries"].([]any)
			first, _ := entries[0].(map[string]any)
			first["match"] = []any{map[string]any{"type": "url_host", "host": host}}
		}), feedKey(), feedKeyID)

		want := embeddedState("feed_invalid")
		if valid {
			want = state{Source: feed.SourceUpdated, PublishedAt: "2026-11-20T10:00:00.000Z", Version: 99, Entries: 1}
		}

		got := selectFeed(t, feed.Options{Keys: testKeys(t), Embedded: embedded(t), Home: withLocal(t, local), Today: today})
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("host %q (-want +got):\n%s", host, diff)
		}
	}
}

// TestFeedSignerPurposeAndValidity covers SEC-18 at selection: certified keys must have purpose feed and be
// valid at published_at, including both endpoints. Rejected candidates leave the embedded feed active.
func TestFeedSignerPurposeAndValidity(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, published, signer string // signer: "" is the feed key
		wantErr                 error
	}{
		{"before not_before", "2025-12-31T23:59:59.999Z", "", sign.ErrKeyNotValid},
		{"at not_before", "2026-01-01T00:00:00.000Z", "", nil},
		{"at not_after", "2027-12-31T23:59:59.999Z", "", nil},
		{"after not_after", "2028-01-01T00:00:00.000Z", "", sign.ErrKeyNotValid},
		{"expired key", "2028-06-01T00:00:00.000Z", "", sign.ErrKeyNotValid},
		{"certified bundle key", embeddedDate, bundleKeyID, sign.ErrWrongPurpose},
		{"revoked key, after revoked_at", embeddedDate, revokedKeyID, sign.ErrKeyRevoked},
		{"revoked key, at revoked_at", revokedAt, revokedKeyID, sign.ErrKeyRevoked},
		{"revoked key, before revoked_at", "2026-05-31T23:59:59.999Z", revokedKeyID, sign.ErrKeyRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key, keyID := feedKey(), feedKeyID
			switch tc.signer {
			case bundleKeyID:
				key, keyID = otherKey(), bundleKeyID
			case revokedKeyID:
				key, keyID = revokedKey(), revokedKeyID
			}

			local := envelope(t, sign.FeedPayloadType, payload(t, version(99, tc.published)), key, keyID)
			env, err := sign.ParseEnvelope(local)
			if err != nil {
				t.Fatal(err)
			}

			keys := testKeys(t)
			verified, signer, err := keys.Verify(env)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify: %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && (verified != nil || signer != "") {
				t.Fatal("rejected envelope returned a payload or signer")
			}

			o := feed.Options{Keys: keys, Embedded: embedded(t), Home: withLocal(t, local), Today: today}
			want := embeddedState("feed_invalid")
			if tc.wantErr == nil {
				o.Today = tc.published[:len("2006-01-02")]
				want = state{Source: feed.SourceUpdated, PublishedAt: tc.published, Version: 99, Entries: 1}
			}
			if diff := cmp.Diff(want, selectFeed(t, o)); diff != "" {
				t.Errorf("selection (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFeedValidityUsesPublicationDate proves that expiring after publication does not invalidate a feed.
// SEC-18 evaluates the signer at published_at; the scan date only determines staleness (FR-1.14).
func TestFeedValidityUsesPublicationDate(t *testing.T) {
	t.Parallel()

	const published = "2027-12-31T23:59:59.999Z"
	data := signedFeed(t, 99, published)
	for _, source := range []string{feed.SourceEmbedded, feed.SourceUpdated} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()

			o := feed.Options{Keys: testKeys(t), Today: "2028-02-01"}
			if source == feed.SourceEmbedded {
				o.Embedded = data
			} else {
				o.Home = withLocal(t, data)
			}

			want := state{
				Source: source, PublishedAt: published, Version: 99, Entries: 1,
				Stale: true, Codes: []string{"feed_stale"},
			}
			if diff := cmp.Diff(want, selectFeed(t, o)); diff != "" {
				t.Errorf("selection after signer expiry (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStalenessBoundary: published_at more than 30 days before the scan date makes
// the feed stale with feed_stale, and the feed is still applied. The days are counted between UTC dates.
func TestStalenessBoundary(t *testing.T) {
	t.Parallel()

	updated := signedFeed(t, 4, "2026-11-20T23:59:59.999Z")
	empty := envelope(t, sign.FeedPayloadType, payload(t, func(doc map[string]any) {
		version(4, "2026-11-20T23:59:59.999Z")(doc)
		doc["entries"] = []any{}
	}), feedKey(), feedKeyID)

	tests := []struct {
		name, today string
		local       []byte
		wantStale   bool
		wantEntries int
	}{
		{"embedded, 30 days", "2026-12-18", nil, false, 1},
		{"embedded, 31 days", "2026-12-19", nil, true, 1},
		{"updated, 30 days", "2026-12-20", updated, false, 1},
		{"updated, 31 days", "2026-12-21", updated, true, 1},
		{"empty updated, 30 days", "2026-12-20", empty, false, 0},
		{"empty updated, 31 days", "2026-12-21", empty, true, 0},
		{"embedded, published in the future", "2026-11-01", nil, false, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			o := feed.Options{Keys: testKeys(t), Embedded: embedded(t), Today: tc.today}
			if tc.local != nil {
				o.Home = withLocal(t, tc.local)
			}

			got := selectFeed(t, o)

			var want []string
			if tc.wantStale {
				want = []string{"feed_stale"}
			}

			if got.Stale != tc.wantStale || got.Entries != tc.wantEntries || !cmp.Equal(got.Codes, want) {
				t.Errorf("stale %v, %d entries, diagnostics %v; want stale %v, %d entries, diagnostics %v",
					got.Stale, got.Entries, got.Codes, tc.wantStale, tc.wantEntries, want)
			}
		})
	}
}

// TestNoVerifiedFeed is the development build (no tag testkeys): no key set, so no
// candidate verifies. A local file, even one signed with the test keys, gets feed_invalid; the snapshot is the
// fallback with no entries, and staleness is never evaluated for it.
func TestNoVerifiedFeed(t *testing.T) {
	t.Parallel()

	fallback := state{Source: feed.SourceEmbedded, PublishedAt: "2026-11-01T00:00:00.000Z", Version: 1}

	tests := []struct {
		name     string
		o        feed.Options
		local    []byte
		wantDiag []string
	}{
		{"nothing", feed.Options{}, nil, nil},
		{"signed local file", feed.Options{}, signedFeed(t, 4, "2026-11-20T10:00:00.000Z"), []string{"feed_invalid"}},
		{"embedded feed", feed.Options{Embedded: embedded(t)}, nil, []string{"feed_invalid"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.o.Today = "2027-06-01"
			if tc.local != nil {
				tc.o.Home = withLocal(t, tc.local)
			}

			want := fallback
			want.Codes = tc.wantDiag

			if diff := cmp.Diff(want, selectFeed(t, tc.o)); diff != "" {
				t.Errorf("selection (-want +got):\n%s", diff)
			}

			if s := feed.DevelopmentFallback(); s.Entries() != nil || s.Stale() {
				t.Errorf("the fallback has %d entries, stale %v; want none and not stale", len(s.Entries()), s.Stale())
			}
		})
	}
}

// TestLoadUsesTheBuild: Load takes the keys and the feed that the build embeds. With the tag testkeys that is the
// generated development feed; without it that is the release feed, or none before its keys are provisioned, and a
// validly test-signed local file still never becomes the active feed (a test in the default build).
func TestLoadUsesTheBuild(t *testing.T) {
	t.Parallel()

	home := withLocal(t, signedFeed(t, 5, "2026-11-20T10:00:00.000Z"))

	s, diags, err := feed.Load(t.Context(), home, today)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	got := state{Source: s.Source(), PublishedAt: s.PublishedAt(), Version: s.Version(), Entries: s.EntryCount(), Stale: s.Stale()}
	for _, d := range diags {
		got.Codes = append(got.Codes, d.Code)
	}

	want := state{Source: feed.SourceEmbedded, PublishedAt: "2026-11-01T00:00:00.000Z", Version: 1, Codes: []string{"feed_invalid"}}
	if keysets.TestKeys {
		want = state{Source: feed.SourceUpdated, PublishedAt: "2026-11-20T10:00:00.000Z", Version: 5, Entries: 1}
	}

	if !keysets.TestKeys && keysets.FeedRoot() != "" {
		base, _, err := feed.Load(t.Context(), "", today)
		if err != nil || base.EntryCount() == 0 {
			t.Fatal("release feed not selected")
		}
		want = state{Source: base.Source(), PublishedAt: base.PublishedAt(), Version: base.Version(), Entries: base.EntryCount(), Stale: base.Stale(), Codes: []string{"feed_invalid"}}
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Load (testkeys %v) (-want +got):\n%s", keysets.TestKeys, diff)
	}

	garbage := withLocal(t, []byte("not a feed"))
	if s, diags, err := feed.Load(t.Context(), garbage, today); err != nil || s.Source() != feed.SourceEmbedded || len(diags) != 1 || diags[0].Code != "feed_invalid" {
		t.Errorf("Load with an invalid local file: source %q, diagnostics %v, error %v; want embedded and feed_invalid", s.Source(), diags, err)
	}
}

// TestSnapshotIsReadOnly: a detector reads the entries of the snapshot and cannot change them.
func TestSnapshotIsReadOnly(t *testing.T) {
	t.Parallel()

	s, _, err := feed.Select(t.Context(), feed.Options{Keys: testKeys(t), Embedded: embedded(t), Today: today})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	first := s.Entries()
	if len(first) != 1 || first[0].ID != "SKB-2025-0001" || first[0].Kind != "malicious" || first[0].Status != "active" ||
		len(first[0].Match) == 0 || first[0].Match[0].Type != "package" || first[0].Match[0].Name != "postmark-mcp" {
		t.Fatalf("entries = %+v, want SKB-2025-0001 matching the npm package postmark-mcp", first)
	}

	first[0].ID, first[0].Match[0].Name, first[0].SourceURLs[0] = "changed", "changed", "changed"
	if again := s.Entries(); again[0].ID != "SKB-2025-0001" || again[0].Match[0].Name != "postmark-mcp" || again[0].SourceURLs[0] == "changed" {
		t.Errorf("a change to the returned entries reached the snapshot: %+v", again[0])
	}
}

// TestSnapshotSlicesAreCopies: every slice of an entry that a detector reads (aliases, source URLs, matches,
// affected ranges, versions) is a copy, so a change through one result never reaches the snapshot.
func TestSnapshotSlicesAreCopies(t *testing.T) {
	t.Parallel()

	data := envelope(t, sign.FeedPayloadType, payload(t, func(doc map[string]any) {
		entries, _ := doc["entries"].([]any)
		entry, _ := entries[0].(map[string]any)
		entry["aliases"] = []any{"GHSA-0000-0000-0000"}
		matches, _ := entry["match"].([]any)
		match, _ := matches[0].(map[string]any)
		match["versions"] = []any{"1.0.16"}
	}), feedKey(), feedKeyID)

	s, _, err := feed.Select(t.Context(), feed.Options{Keys: testKeys(t), Embedded: data, Today: today})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	want := s.Entries()
	if len(want) != 1 || len(want[0].Aliases) != 1 || len(want[0].SourceURLs) != 1 || len(want[0].Match) != 1 ||
		len(want[0].Match[0].Affected) != 1 || len(want[0].Match[0].Versions) != 1 {
		t.Fatalf("entries = %+v, want one entry with one alias, URL, match, range and version", want)
	}

	got := s.Entries()
	got[0].Aliases[0], got[0].SourceURLs[0] = "changed", "changed"
	got[0].Match[0].Affected[0].Introduced, got[0].Match[0].Versions[0] = "changed", "changed"

	again := s.Entries()
	again[0].Match[0] = feed.Match{Type: "changed"}

	if diff := cmp.Diff(want, s.Entries()); diff != "" {
		t.Errorf("a change to the returned entries reached the snapshot (-before +after):\n%s", diff)
	}
}

// TestClientAdvisories: client_advisories of the verified payload reach the snapshot (SCN-707), in the order of
// the feed, and a change through one result never reaches the snapshot.
func TestClientAdvisories(t *testing.T) {
	t.Parallel()

	data := envelope(t, sign.FeedPayloadType, payload(t, func(doc map[string]any) {
		doc["client_advisories"] = []any{
			map[string]any{
				"client": "cursor", "advisory_id": "CVE-2025-0001", "aliases": []any{"GHSA-2222-3333-4444"}, "fixed_in": "1.3.9",
				"introduced_in": "1.0.0", "severity": "high", "summary": "s", "source_url": "https://advisories.example.com/c",
			},
			map[string]any{
				"client": "claude-code", "advisory_id": "CVE-2025-0002", "fixed_in": "1.0.111", "severity": "high",
				"source_url": "https://advisories.example.com/a",
			},
		}
	}), feedKey(), feedKeyID)

	s, _, err := feed.Select(t.Context(), feed.Options{Keys: testKeys(t), Embedded: data, Today: today})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}

	want := []feed.ClientAdvisory{
		{
			Client: "cursor", AdvisoryID: "CVE-2025-0001", Aliases: []string{"GHSA-2222-3333-4444"}, FixedIn: "1.3.9",
			IntroducedIn: "1.0.0", Severity: "high", Summary: "s", SourceURL: "https://advisories.example.com/c",
		},
		{Client: "claude-code", AdvisoryID: "CVE-2025-0002", FixedIn: "1.0.111", Severity: "high", SourceURL: "https://advisories.example.com/a"},
	}
	if diff := cmp.Diff(want, s.ClientAdvisories()); diff != "" {
		t.Fatalf("client advisories (-want +got):\n%s", diff)
	}

	got := s.ClientAdvisories()
	got[0].Aliases[0], got[1].FixedIn = "changed", "changed"

	if diff := cmp.Diff(want, s.ClientAdvisories()); diff != "" {
		t.Errorf("a change to the returned advisories reached the snapshot (-before +after):\n%s", diff)
	}

	if a := feed.DevelopmentFallback().ClientAdvisories(); a != nil {
		t.Errorf("the fallback has advisories %+v, want none", a)
	}
}

// TestLoadKeySetErrors (SEC-18, fail closed): only a build that embeds no key set at all is the development
// build with the fallback. A key set that the build embeds but that does not certify (signed by a key that is
// not the root key, or malformed) stops the selection with an error, and no snapshot is returned.
func TestLoadKeySetErrors(t *testing.T) {
	t.Parallel()

	_, notCertified := certify(t, otherKey())
	if !errors.Is(notCertified, sign.ErrNotCertified) {
		t.Fatalf("a key set signed by another key under the root kid: %v, want ErrNotCertified", notCertified)
	}

	home := withLocal(t, signedFeed(t, 5, "2026-11-20T10:00:00.000Z"))

	for name, keyErr := range map[string]error{
		"not certified by the root": notCertified,
		"malformed key set":         fmt.Errorf("%w: the embedded feed-root key set: %w", sign.ErrNotCertified, sign.ErrKeySet),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, diags, err := feed.LoadWith(t.Context(), func() (*sign.FeedKeys, error) { return nil, keyErr },
				embedded(t), home, today)
			if !errors.Is(err, keyErr) || s.Version() != 0 || s.Source() != "" || diags != nil {
				t.Errorf("LoadWith: version %d, source %q, diagnostics %v, error %v; want the key set error and no snapshot",
					s.Version(), s.Source(), diags, err)
			}
		})
	}

	s, diags, err := feed.LoadWith(t.Context(), func() (*sign.FeedKeys, error) { return nil, sign.ErrNoEmbeddedKeys },
		embedded(t), home, today)
	if err != nil || s.Version() != 1 || s.StaleEvaluated() || len(diags) != 2 {
		t.Errorf("no embedded key set: version %d, evaluated %v, %d diagnostics, error %v; want the fallback and two feed_invalid",
			s.Version(), s.StaleEvaluated(), len(diags), err)
	}

	s, _, err = feed.LoadWith(t.Context(), func() (*sign.FeedKeys, error) { return testKeys(t), nil }, embedded(t), home, today)
	if err != nil || s.Source() != feed.SourceUpdated || s.Version() != 5 {
		t.Errorf("certified keys: source %q, version %d, error %v; want updated version 5", s.Source(), s.Version(), err)
	}
}

// TestInvalidDate: a scan date that is not a date is an error, never a fresh feed.
func TestInvalidDate(t *testing.T) {
	t.Parallel()

	for _, d := range []string{"", "2026-13-01", "yesterday"} {
		s, diags, err := feed.Select(t.Context(), feed.Options{Keys: testKeys(t), Embedded: embedded(t), Today: d})
		if err == nil || s.Version() != 0 || diags != nil {
			t.Errorf("Select(today %q): version %d, diagnostics %v, error %v; want an error and no snapshot", d, s.Version(), diags, err)
		}
	}
}

// TestMutatedLocalFeed (SEC-4, SEC-18): a truncated local feed is feed_invalid and the embedded feed stays in use; a
// one-bit change of a validly signed one is feed_invalid too, or leaves the signed feed exactly as it was: no change
// ever selects other content. A payload that is changed before it is signed is feed_invalid or a complete feed,
// never a selection without a version, a date or a source. The positions are a fixed sample, to keep the test short.
func TestMutatedLocalFeed(t *testing.T) {
	t.Parallel()

	keys, builtIn := testKeys(t), embedded(t)
	signed := signedFeed(t, 4, newFeedDate)
	want := state{Source: feed.SourceUpdated, PublishedAt: newFeedDate, Version: 4, Entries: 1}
	o := feed.Options{Keys: keys, Embedded: builtIn, Home: withLocal(t, signed), Today: today}

	selectLocal := func(data []byte) state {
		if err := os.WriteFile(localPath(o.Home), data, 0o600); err != nil {
			t.Fatal(err)
		}

		return selectFeed(t, o)
	}

	// content is what the detectors read of the local feed that selectLocal has written.
	content := func() []any {
		s, _, err := feed.Select(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}

		return []any{s.Entries(), s.ClientAdvisories()}
	}

	if diff := cmp.Diff(want, selectLocal(signed)); diff != "" {
		t.Fatalf("the unchanged feed (-want +got):\n%s", diff)
	}

	wantContent := content()

	const stride = 41 // prime, so that the sample meets every position of a base64 group

	refused := embeddedState("feed_invalid")

	for i := 0; i < len(signed); i += stride {
		if got := selectLocal(signed[:i]); !cmp.Equal(refused, got) {
			t.Errorf("the first %d bytes: %+v, want feed_invalid and the embedded feed", i, got)
		}

		changed := bytes.Clone(signed)
		changed[i] ^= 1

		switch got := selectLocal(changed); {
		case cmp.Equal(refused, got):
		case !cmp.Equal(want, got):
			t.Errorf("byte %d changed: %+v, want feed_invalid or the signed feed", i, got)
		default:
			if diff := cmp.Diff(wantContent, content()); diff != "" {
				t.Errorf("byte %d changed: the feed is used with other content (-signed +got):\n%s", i, diff)
			}
		}
	}

	doc := payload(t, version(4, newFeedDate))
	for i := 0; i < len(doc); i += stride {
		changed := bytes.Clone(doc)
		changed[i] ^= 1

		got := selectLocal(envelope(t, sign.FeedPayloadType, changed, feedKey(), feedKeyID))
		older := cmp.Equal(embeddedState(), got) // a valid feed_version that is not higher

		if !cmp.Equal(refused, got) && !older && (got.Source != feed.SourceUpdated || got.Version <= 3 || got.PublishedAt == "") {
			t.Errorf("payload byte %d changed before signing: %+v, want feed_invalid or a complete feed", i, got)
		}
	}
}
