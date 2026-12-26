// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/sign"
)

// Feed key rotation (ADR 0022, scan-engine §8.8 "Key hierarchy" and verification step 1; SEC-18, SG-17): a newer
// key set, signed by the embedded feed-root key and with a higher version, rotates and revokes the feed signing
// keys without a new binary. Every broken link of the chain is a vector of
// testdata/conformance/sign/keysets.jsonl, written by the generator below:
// tools/go test ./internal/scan/feed -run TestKeySetVectors -update-keysets.

// TestMain adds the flag -update-keysets, which rewrites keysets.jsonl from buildHierarchyVectors.
func TestMain(m *testing.M) {
	flag.Bool("update-keysets", false, "rewrite testdata/conformance/sign/keysets.jsonl")
	os.Exit(m.Run())
}

const (
	keySetVectors = "../../../testdata/conformance/sign/keysets.jsonl"
	key2ID        = "secruna-feed-2027a"
	key3ID        = "secruna-feed-2027b"
	newFeedDate   = "2026-11-24T10:00:00.000Z"
)

// The rotated signing keys are not marked test keys of pkg/sign, so that sign.CheckRelease accepts the key sets
// that introduce them in every build.
func key2() ed25519.PrivateKey { return testKey("secruna-feed-2027a-TEST-ONLY-key-do-not-trust") }
func key3() ed25519.PrivateKey { return testKey("secruna-feed-2027b-TEST-ONLY-key-do-not-trust") }

func rootSetText() string {
	return `{"schema":"secruna.keyset/v1","keys":[{"kid":"` + rootKeyID + `","alg":"ed25519","purpose":"feed-root",` +
		`"public_key":"` + pub(rootKey()) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2030-12-31T23:59:59.999Z"}]}`
}

// feedKeyDoc is one key-set entry of purpose feed.
func feedKeyDoc(kid string, k ed25519.PrivateKey, notBefore, notAfter, revoked string) map[string]any {
	doc := map[string]any{
		"kid": kid, "alg": "ed25519", "purpose": "feed", "public_key": pub(k), "not_before": notBefore, "not_after": notAfter,
	}
	if revoked != "" {
		doc["revoked_at"] = revoked
	}

	return doc
}

// keySetEnv is a key-set envelope of the given version (0 leaves version out, as in Scan v0.1) signed by signer
// under kid.
func keySetEnv(t *testing.T, signer ed25519.PrivateKey, kid string, ver int, keys ...map[string]any) string {
	t.Helper()

	doc := map[string]any{"schema": "secruna.keyset/v1", "issued_at": "2026-11-01T00:00:00.000Z", "keys": keys}
	if ver != 0 {
		doc["version"] = ver
	}

	payload, err := canon.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return string(envelope(t, sign.KeySetPayloadType, payload, signer, kid))
}

// v01Set is the key set of Scan v0.1: no version, the test feed key valid for two years.
func v01Set(t *testing.T) string {
	t.Helper()

	return keySetEnv(t, rootKey(), rootKeyID, 0,
		feedKeyDoc(feedKeyID, feedKey(), "2026-01-01T00:00:00.000Z", "2027-12-31T23:59:59.999Z", ""))
}

// key2Doc is key 2, valid for exactly 400 days from 2026-11-01.
func key2Doc(revoked string) map[string]any {
	return feedKeyDoc(key2ID, key2(), "2026-11-01T00:00:00.000Z", "2027-12-06T00:00:00.000Z", revoked)
}

// hierarchyVector is one line of keysets.jsonl: the root key set, the key set in use, an optional newer key set
// that is offered (Rotate), the outcome of the offer, an optional feed, and the outcome of the feed under the key
// set in use after the offer.
type hierarchyVector struct {
	ID     string `json:"id"`
	Note   string `json:"note"`
	Root   string `json:"root"`
	InUse  string `json:"in_use"`
	Next   string `json:"next,omitempty"`
	Rotate string `json:"rotate,omitempty"` // ok, not_certified, replay, current, key_lifetime
	Feed   string `json:"feed,omitempty"`
	Verify string `json:"verify,omitempty"` // ok, revoked, not_valid, signed_by_root, unknown_key
}

func feedBy(t *testing.T, k ed25519.PrivateKey, kid, published string) string {
	t.Helper()
	return string(envelope(t, sign.FeedPayloadType, payload(t, version(4, published)), k, kid))
}

// buildHierarchyVectors is the generator of keysets.jsonl. Ed25519 signatures are deterministic, so the output is.
func buildHierarchyVectors(t *testing.T) []hierarchyVector {
	t.Helper()

	v01 := v01Set(t)
	v2 := keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc(""))
	v3 := keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc(""))
	byKey2 := feedBy(t, key2(), key2ID, newFeedDate)

	return []hierarchyVector{
		{
			ID: "scan-v01", Note: "the Scan v0.1 key set without version and its example feed still verify",
			InUse: v01, Feed: string(embedded(t)), Verify: "ok",
		},
		{
			ID: "rotate-new-key", Note: "a newer root-signed key set introduces a second signing key, valid exactly 400 days",
			InUse: v01, Next: v2, Rotate: "ok", Feed: byKey2, Verify: "ok",
		},
		{
			ID: "new-key-before-rotation", Note: "the second signing key is unknown before its key set is accepted",
			InUse: v01, Feed: byKey2, Verify: "unknown_key",
		},
		{
			ID: "next-signed-by-feed-key", Note: "a newer key set signed by a feed signing key, not by the root",
			InUse: v01, Next: keySetEnv(t, feedKey(), feedKeyID, 2, key2Doc("")), Rotate: "not_certified", Feed: byKey2, Verify: "unknown_key",
		},
		{
			ID: "next-signed-by-other-key-as-root", Note: "a newer key set whose signature claims the root kid but is made by another key",
			InUse: v01, Next: keySetEnv(t, key3(), rootKeyID, 2, key2Doc("")), Rotate: "not_certified",
		},
		{
			ID: "replay-lower-version", Note: "a key set with a lower version than the one in use",
			InUse: v3, Next: v2, Rotate: "replay", Feed: byKey2, Verify: "ok",
		},
		{
			ID: "same-version", Note: "a key set with the version in use is not accepted again",
			InUse: v2, Next: keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc(""), feedKeyDoc(key3ID, key3(), "2026-11-01T00:00:00.000Z", "2027-11-01T00:00:00.000Z", "")),
			Rotate: "current", Feed: feedBy(t, key3(), key3ID, newFeedDate), Verify: "unknown_key",
		},
		{
			ID: "negative-version", Note: "a key set with a negative version is not a key set",
			InUse: v01, Next: keySetEnv(t, rootKey(), rootKeyID, -1, key2Doc("")), Rotate: "not_certified",
		},
		{
			ID: "revoked-in-key-set-in-use", Note: "a newer key set revokes key 2; a feed published after revoked_at is rejected",
			InUse: v2, Next: keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc("2026-11-20T00:00:00.000Z"),
				feedKeyDoc(key3ID, key3(), "2026-11-20T00:00:00.000Z", "2027-11-20T00:00:00.000Z", "")),
			Rotate: "ok", Feed: byKey2, Verify: "revoked",
		},
		{
			ID: "revoked-key-backdated-feed", Note: "revocation rejects a feed backdated before revoked_at, even with a higher feed version",
			InUse: v2, Next: keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc("2026-11-20T00:00:00.000Z")),
			Rotate: "ok", Feed: feedBy(t, key2(), key2ID, "2026-11-19T23:59:59.999Z"), Verify: "revoked",
		},
		{
			ID: "expired-at-published-at", Note: "the signing key is past not_after at published_at",
			InUse: v01, Next: v2, Rotate: "ok", Feed: feedBy(t, key2(), key2ID, "2027-12-06T00:00:00.001Z"), Verify: "not_valid",
		},
		{
			ID: "key-valid-401-days", Note: "a signing key valid for more than 400 days is refused",
			InUse: v01, Next: keySetEnv(t, rootKey(), rootKeyID, 2,
				feedKeyDoc(key2ID, key2(), "2026-11-01T00:00:00.000Z", "2027-12-06T00:00:00.001Z", "")), Rotate: "key_lifetime",
		},
		{
			ID: "feed-signed-by-root", Note: "a feed signed directly by the feed-root key",
			InUse: v01, Next: v2, Rotate: "ok", Feed: feedBy(t, rootKey(), rootKeyID, newFeedDate), Verify: "signed_by_root",
		},
		{
			ID: "rotated-out-key", Note: "a key that the newer key set no longer lists signs no feed",
			InUse: v01, Next: v2, Rotate: "ok", Feed: feedBy(t, feedKey(), feedKeyID, newFeedDate), Verify: "unknown_key",
		},
	}
}

func rotateOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, sign.ErrKeySetReplay):
		return "replay"
	case errors.Is(err, sign.ErrKeySetCurrent):
		return "current"
	case errors.Is(err, sign.ErrKeyLifetime):
		return "key_lifetime"
	case errors.Is(err, sign.ErrNotCertified):
		return "not_certified"
	}

	return "other: " + err.Error()
}

func verifyOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, sign.ErrSignedByRoot):
		return "signed_by_root"
	case errors.Is(err, sign.ErrKeyRevoked):
		return "revoked"
	case errors.Is(err, sign.ErrKeyNotValid):
		return "not_valid"
	case errors.Is(err, sign.ErrUnknownKey):
		return "unknown_key"
	}

	return "other: " + err.Error()
}

func parseEnv(t *testing.T, text string) *sign.Envelope {
	t.Helper()

	env, err := sign.ParseEnvelope([]byte(text))
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}

	return env
}

// runHierarchyVector returns the outcomes of one vector: the offered key set, then the feed under the key set in
// use afterwards (the newer one when it was accepted, otherwise the one in use before).
func runHierarchyVector(t *testing.T, v hierarchyVector) (rotate, verify string) {
	t.Helper()

	root, err := sign.ParseKeySet([]byte(v.Root))
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	keys, err := sign.CertifyFeedKeys(root, parseEnv(t, v.InUse))
	if err != nil {
		t.Fatalf("key set in use: %v", err)
	}

	if v.Next != "" {
		next, err := keys.Rotate(parseEnv(t, v.Next))
		if rotate = rotateOutcome(err); err == nil {
			keys = next
		} else if next != nil {
			t.Error("a refused key set returned keys")
		}
	}

	if v.Feed != "" {
		got, kid, err := keys.Verify(parseEnv(t, v.Feed))
		if verify = verifyOutcome(err); err != nil && (got != nil || kid != "") {
			t.Error("a rejected feed returned a payload or a key id")
		}
	}

	return rotate, verify
}

// TestKeySetVectors is criteria 1 to 3 at the level of the key sets: keysets.jsonl equals its generator, and every
// vector has its outcome. It covers each broken link of the chain (non-root signer, replay, revocation, expiry
// at published_at, a key valid for more than 400 days, a feed signed by the root), rotation to a second signing
// key with the same root, and the Scan v0.1 key set and feed.
func TestKeySetVectors(t *testing.T) {
	t.Parallel()

	var want bytes.Buffer

	for _, v := range buildHierarchyVectors(t) {
		v.Root = rootSetText()

		line, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		want.Write(append(line, '\n'))
	}

	if flag.Lookup("update-keysets").Value.String() == "true" {
		if err := os.WriteFile(keySetVectors, want.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	file, err := os.ReadFile(keySetVectors)
	if err != nil {
		t.Fatalf("read %s: %v", keySetVectors, err)
	}

	if !bytes.Equal(file, want.Bytes()) {
		t.Errorf("%s differs from its generator; run with -update-keysets", keySetVectors)
	}

	for _, line := range strings.Split(strings.TrimSuffix(string(file), "\n"), "\n") {
		var v hierarchyVector

		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&v); err != nil {
			t.Fatalf("vector line: %v", err)
		}

		t.Run(v.ID, func(t *testing.T) {
			rotate, verify := runHierarchyVector(t, v)
			if diff := cmp.Diff([2]string{v.Rotate, v.Verify}, [2]string{rotate, verify}); diff != "" {
				t.Errorf("%s: outcome [rotate verify] (-want +got):\n%s", v.Note, diff)
			}
		})
	}
}

// TestScanV01KeySetFiles checks the files that Scan v0.1 embeds in a build with the tag testkeys: the
// feed-root key set, the root-signed feed key set without version, and the embedded example feed still verify,
// and that key set has version 0, so that any versioned key set is newer.
func TestScanV01KeySetFiles(t *testing.T) {
	t.Parallel()

	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "pkg", "sign", "keysets", "testkeys", name))
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	root, err := sign.ParseKeySet(read("feed-root.json"))
	if err != nil {
		t.Fatal(err)
	}

	keys, err := sign.CertifyFeedKeys(root, parseEnv(t, string(read("feed.dsse.json"))))
	if err != nil {
		t.Fatalf("the Scan v0.1 key set: %v", err)
	}

	if _, kid, err := keys.Verify(parseEnv(t, string(embedded(t)))); err != nil || kid != feedKeyID || keys.Version() != 0 {
		t.Errorf("the Scan v0.1 feed: key %q, error %v, key set version %d; want %q, nil, 0", kid, err, keys.Version(), feedKeyID)
	}
}

const keySetPath = "/secruna/feed/releases/latest/download/feed.keyset.dsse.json"

// serveKeySet answers the key-set URL with keySet and every other path with the feed.
func serveKeySet(t *testing.T, keySet, feedData string) feed.UpdateOptions {
	t.Helper()

	o, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == keySetPath {
			_, _ = w.Write([]byte(keySet))
			return
		}

		_, _ = w.Write([]byte(feedData))
	})

	return o
}

func statePath(home string) string { return filepath.Join(home, filepath.FromSlash(feed.StateFile)) }

// TestRotationWithoutANewBinary runs the rotation end to end: the same embedded keys (the binary is unchanged)
// reject a feed of a second signing key; after the key-set update accepted the newer root-signed key set and kept
// it in state.json, the feed update installs that feed and the selection uses it.
func TestRotationWithoutANewBinary(t *testing.T) {
	byKey2 := feedBy(t, key2(), key2ID, newFeedDate)
	o := serveKeySet(t, keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc("")), byKey2)
	embeddedKeys := o.Keys

	if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrInvalid) {
		t.Fatalf("feed of key 2 before the key-set update: %v, want ErrInvalid", err)
	}

	keys, err := feed.UpdateKeySet(t.Context(), o, "")
	if err != nil {
		t.Fatalf("UpdateKeySet: %v", err)
	}

	if keys.Version() != 2 {
		t.Errorf("key set version %d after the update, want 2", keys.Version())
	}

	inUse, err := feed.KeysInUse(embeddedKeys, o.Home)
	if err != nil || inUse.Version() != 2 {
		t.Fatalf("KeysInUse: version %v, error %v; want the kept key set of version 2", inUse.Version(), err)
	}

	o.Keys = inUse
	if _, err := feed.Update(t.Context(), o); err != nil {
		t.Fatalf("feed of key 2 after the key-set update: %v", err)
	}

	got := selectFeed(t, feed.Options{Keys: inUse, Embedded: o.Embedded, Home: o.Home, Today: "2026-11-25"})
	if got.Source != feed.SourceUpdated || got.Version != 4 {
		t.Errorf("selection: %+v; want the updated feed of version 4", got)
	}

	checkModes(t, o.Home)
}

// TestRevocationSurvivesReload rejects backdated feeds under the persisted revoking key set.
func TestRevocationSurvivesReload(t *testing.T) {
	byKey2 := feedBy(t, key2(), key2ID, "2026-11-19T23:59:59.999Z")
	o := serveKeySet(t, keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc("2026-11-20T00:00:00.000Z")), byKey2)
	if _, err := feed.UpdateKeySet(t.Context(), o, ""); err != nil {
		t.Fatal(err)
	}
	keys, err := feed.KeysInUse(o.Keys, o.Home)
	if err != nil {
		t.Fatal(err)
	}
	if payload, kid, err := keys.Verify(parseEnv(t, byKey2)); !errors.Is(err, sign.ErrKeyRevoked) || payload != nil || kid != "" {
		t.Fatalf("reloaded revocation: payload present %t, key %q, error %v", payload != nil, kid, err)
	}
	o.Keys = keys
	if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrInvalid) {
		t.Fatalf("backdated feed update: %v, want ErrInvalid", err)
	}
	if _, err := os.Stat(filepath.Join(o.Home, filepath.FromSlash(feed.LocalFile))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected feed was installed: %v", err)
	}
}

// TestKeySetUpdateRefusals: a key set that is not signed by the root, an older one than the one kept, and an
// unreadable answer are refused, and state.json is left as it was. The same version is up to date.
func TestKeySetUpdateRefusals(t *testing.T) {
	v2 := keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc(""))
	v3 := keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc(""))

	for _, tc := range []struct {
		name, kept, offered string
		want                error
	}{
		{"not root-signed", "", keySetEnv(t, feedKey(), feedKeyID, 2, key2Doc("")), sign.ErrNotCertified},
		{"replay of an older key set", v3, v2, sign.ErrKeySetReplay},
		{"not an envelope", "", "not json", feed.ErrKeySetInvalid},
		{"key valid 401 days", "", keySetEnv(t, rootKey(), rootKeyID, 2,
			feedKeyDoc(key2ID, key2(), "2026-11-01T00:00:00.000Z", "2027-12-06T00:00:00.001Z", "")), sign.ErrKeyLifetime},
		// A key without not_after (or not_before) is not a key without expiry: the key set does not parse.
		{"key without not_after", "", keySetEnv(t, rootKey(), rootKeyID, 2,
			feedKeyDoc(key2ID, key2(), "2026-11-01T00:00:00.000Z", "", "")), sign.ErrNotCertified},
		{"key without not_before", "", keySetEnv(t, rootKey(), rootKeyID, 2,
			feedKeyDoc(key2ID, key2(), "", "2027-12-06T00:00:00.000Z", "")), sign.ErrNotCertified},
		{"same version", v2, v2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := serveKeySet(t, tc.offered, "")

			if tc.kept != "" {
				prep := serveKeySet(t, tc.kept, "")
				prep.Home = o.Home

				if _, err := feed.UpdateKeySet(t.Context(), prep, ""); err != nil {
					t.Fatalf("keep %s: %v", tc.name, err)
				}

				kept, err := feed.KeysInUse(o.Keys, o.Home)
				if err != nil {
					t.Fatal(err)
				}

				o.Keys = kept
			}

			before, _ := os.ReadFile(statePath(o.Home))

			_, err := feed.UpdateKeySet(t.Context(), o, "")
			if !errors.Is(err, tc.want) || (tc.want != nil) != (err != nil) {
				t.Errorf("UpdateKeySet: %v, want %v", err, tc.want)
			}

			after, _ := os.ReadFile(statePath(o.Home))
			if !bytes.Equal(before, after) {
				t.Error("state.json changed")
			}
		})
	}
}

// TestKeySetDownloadError: a key set that cannot be downloaded is an error of the download (ErrDownload, as for the
// feed), not a refused key set (ErrKeySetInvalid), and nothing is written.
func TestKeySetDownloadError(t *testing.T) {
	t.Parallel()

	o, _ := serve(t, http.NotFound)

	keys, err := feed.UpdateKeySet(t.Context(), o, "")
	if keys != nil || !errors.Is(err, feed.ErrDownload) || errors.Is(err, feed.ErrKeySetInvalid) {
		t.Errorf("UpdateKeySet on HTTP 404: keys %t, error %v; want no keys and ErrDownload only", keys != nil, err)
	}

	if entries, _ := os.ReadDir(o.Home); len(entries) != 0 {
		t.Errorf("%d entries written below home, want none", len(entries))
	}
}

// TestStateFailsClosed: a state.json that does not verify under the embedded root makes the keys unusable (no
// fallback to the embedded key set, which could still list a revoked key); a kept key set that is not newer than
// the embedded one (a new binary) gives way to the embedded keys; no state.json is the embedded keys.
func TestStateFailsClosed(t *testing.T) {
	t.Parallel()

	v01Keys := testKeys(t)
	v2 := keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc(""))
	v3 := keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc(""))

	// A newer binary that embeds key set 3: key 2 is listed in key set 3 and in the kept key set 2, so only the
	// version tells which keys were returned.
	root, err := sign.ParseKeySet([]byte(rootSetText()))
	if err != nil {
		t.Fatal(err)
	}

	v3Keys, err := sign.CertifyFeedKeys(root, parseEnv(t, v3))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, state string
		embedded    *sign.FeedKeys // nil is the key set of Scan v0.1
		wantVersion int
		wantErr     bool
	}{
		{"absent", "", nil, 0, false},
		{"kept version 2", `{"keyset":` + v2 + `,"keyset_version":2}`, nil, 2, false},
		{"kept older than embedded", `{"keyset":` + v2 + `,"keyset_version":2}`, v3Keys, 3, false},
		{"kept same as embedded", `{"keyset":` + v3 + `,"keyset_version":3}`, v3Keys, 3, false},
		{"version mismatch", `{"keyset":` + v2 + `,"keyset_version":3}`, nil, 0, true},
		{"not root-signed", `{"keyset":` + keySetEnv(t, key3(), rootKeyID, 2, key2Doc("")) + `,"keyset_version":2}`, nil, 0, true},
		{"not json", `{`, nil, 0, true},
		{"unknown member", `{"keyset":` + v2 + `,"keyset_version":2,"x":1}`, nil, 0, true},
		{"accepted feed version only", `{"feed_version":5}`, nil, 0, false},
		{"key set and accepted feed version", `{"keyset":` + v2 + `,"keyset_version":2,"feed_version":5}`, nil, 2, false},
		{"no member", `{}`, nil, 0, true},
		{"null", `null`, nil, 0, true},
		{"null key set", `{"keyset":null,"feed_version":5}`, nil, 0, true},
		{"key set version without a key set", `{"keyset_version":2,"feed_version":5}`, nil, 0, true},
		{"negative feed version", `{"keyset":` + v2 + `,"keyset_version":2,"feed_version":-1}`, nil, 0, true},
		{"feed version beyond an integer", `{"feed_version":99999999999999999999}`, nil, 0, true},
		{"data after the document", `{"feed_version":5}{}`, nil, 0, true},
		{"nested 100000 deep", `{"keyset":` + strings.Repeat("[", 100000), nil, 0, true},
		{"larger than 5 MiB", `{"feed_version":5}` + strings.Repeat(" ", 5<<20), nil, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			if tc.state != "" {
				if err := os.MkdirAll(filepath.Join(home, "feed"), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(statePath(home), []byte(tc.state), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			embeddedKeys := tc.embedded
			if embeddedKeys == nil {
				embeddedKeys = v01Keys
			}

			keys, err := feed.KeysInUse(embeddedKeys, home)

			switch {
			case tc.wantErr && (err == nil || keys != nil):
				t.Errorf("KeysInUse: keys %v, error %v; want no keys and an error", keys != nil, err)
			case !tc.wantErr && (err != nil || keys.Version() != tc.wantVersion):
				t.Errorf("KeysInUse: error %v; want the keys of version %d", err, tc.wantVersion)
			case !tc.wantErr && tc.embedded != nil && keys != tc.embedded:
				t.Error("KeysInUse: a kept key set that is not newer than the embedded one was used")
			}
		})
	}
}

// loadInUse is the selection of LoadInUseWith for the embedded keys k, the embedded test feed and home.
func loadInUse(t *testing.T, k *sign.FeedKeys, home string) state {
	t.Helper()

	s, diags, err := feed.LoadInUseWith(t.Context(), func() (*sign.FeedKeys, error) { return k, nil }, embedded(t), home, "2026-11-25")
	if err != nil {
		t.Fatalf("LoadInUseWith: %v", err)
	}

	st := state{Source: s.Source(), PublishedAt: s.PublishedAt(), Version: s.Version(), Entries: s.EntryCount()}
	for _, d := range diags {
		st.Codes = append(st.Codes, d.Code)
	}

	return st
}

// TestInUseEntryPointsRotateAndRevoke drives UpdateInUseWith and LoadInUseWith, the entry points of the feed update and of
// the selection with rotation, from nothing but the embedded keys of the build: a feed of a second signing key is
// installed and selected once the newer root-signed key set is fetched, and a later key set that revokes that key
// makes the installed feed invalid at the next selection, without a new binary.
func TestInUseEntryPointsRotateAndRevoke(t *testing.T) {
	byKey2 := feedBy(t, key2(), key2ID, newFeedDate)
	o := serveKeySet(t, keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc("")), byKey2)
	embeddedKeys := o.Keys

	res, err := feed.UpdateInUseWith(t.Context(), o)
	if err != nil || res.Version != 4 {
		t.Fatalf("UpdateInUseWith with key set 2: result %+v, error %v; want feed version 4 installed", res, err)
	}

	// The embedded test feed is signed by the Scan v0.1 key, which key sets 2 and 3 no longer list: it is invalid
	// under the keys in use from here on.
	rotated := state{Source: feed.SourceUpdated, PublishedAt: newFeedDate, Version: 4, Entries: 1, Codes: []string{"feed_invalid"}}
	if diff := cmp.Diff(rotated, loadInUse(t, embeddedKeys, o.Home)); diff != "" {
		t.Errorf("LoadInUseWith after the rotation (-want +got):\n%s", diff)
	}

	revoking := serveKeySet(t, keySetEnv(t, rootKey(), rootKeyID, 3, key2Doc("2026-11-20T00:00:00.000Z")), byKey2)
	revoking.Home, revoking.Keys = o.Home, embeddedKeys

	if _, err := feed.UpdateInUseWith(t.Context(), revoking); !errors.Is(err, feed.ErrInvalid) {
		t.Fatalf("UpdateInUseWith with the revoking key set 3: %v, want ErrInvalid for the feed of the revoked key", err)
	}

	// The installed feed of the revoked key is no longer used: no candidate verifies, so the selection reports both
	// as feed_invalid and falls back (feed.DevelopmentFallback).
	fallback := feed.DevelopmentFallback()
	revoked := state{Source: fallback.Source(), PublishedAt: fallback.PublishedAt(), Version: fallback.Version(), Codes: []string{"feed_invalid", "feed_invalid"}}

	if diff := cmp.Diff(revoked, loadInUse(t, embeddedKeys, o.Home)); diff != "" {
		t.Errorf("LoadInUseWith after the revocation (-want +got):\n%s", diff)
	}
}

// TestUpdateInUseRefusesBeforeTheFeed: a key set that the embedded root did not sign stops UpdateInUseWith before the
// feed is requested, and nothing is written. Without certified keys nothing is requested at all.
func TestUpdateInUseRefusesBeforeTheFeed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		noKeys bool
		want   error
	}{
		{name: "not root-signed", want: sign.ErrNotCertified},
		{name: "no certified keys", noKeys: true, want: feed.ErrKeySetInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var feedRequests, requests atomic.Int32

			keySet := keySetEnv(t, feedKey(), feedKeyID, 2, key2Doc(""))
			byKey2 := feedBy(t, key2(), key2ID, newFeedDate)

			o, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				if r.URL.Path == keySetPath {
					_, _ = w.Write([]byte(keySet))
					return
				}

				feedRequests.Add(1)
				_, _ = w.Write([]byte(byKey2))
			})
			if tc.noKeys {
				o.Keys = nil
			}

			if _, err := feed.UpdateInUseWith(t.Context(), o); !errors.Is(err, tc.want) {
				t.Errorf("UpdateInUseWith: %v, want %v", err, tc.want)
			}

			if feedRequests.Load() != 0 || (tc.noKeys && requests.Load() != 0) {
				t.Errorf("%d requests, %d for the feed; want the feed never requested", requests.Load(), feedRequests.Load())
			}

			if entries, _ := os.ReadDir(o.Home); len(entries) != 0 {
				t.Errorf("%d entries written below home, want none", len(entries))
			}
		})
	}
}

// TestLoadInUseFailsClosed: a development build (no embedded keys) gets the development fallback; a state.json
// that does not verify is ErrKeys and no snapshot, never the embedded keys.
func TestLoadInUseFailsClosed(t *testing.T) {
	t.Parallel()

	noKeys := func() (*sign.FeedKeys, error) { return nil, sign.ErrNoEmbeddedKeys }

	s, _, err := feed.LoadInUseWith(t.Context(), noKeys, nil, t.TempDir(), "2026-11-25")
	if err != nil || s.Source() != feed.SourceEmbedded || s.StaleEvaluated() {
		t.Errorf("development build: source %q, stale evaluated %t, error %v; want the development fallback",
			s.Source(), s.StaleEvaluated(), err)
	}

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "feed"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(statePath(home), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	keys := testKeys(t)

	s, _, err = feed.LoadInUseWith(t.Context(), func() (*sign.FeedKeys, error) { return keys, nil }, embedded(t), home, "2026-11-25")
	if !errors.Is(err, feed.ErrKeys) || s.Source() != "" {
		t.Errorf("broken state.json: source %q, error %v; want ErrKeys and no snapshot", s.Source(), err)
	}
}

// acceptFeed5 installs feed version 5 under the key set in use and returns the options that reach the same home.
func acceptFeed5(t *testing.T) feed.UpdateOptions {
	t.Helper()

	o := serveKeySet(t, v01Set(t), string(signedFeed(t, 5, newFeedDate)))
	if res, err := feed.UpdateInUseWith(t.Context(), o); err != nil || res.Version != 5 || res.UpToDate {
		t.Fatalf("install feed 5: result %+v, error %v", res, err)
	}

	return o
}

// offer runs the update of o, with its embedded keys and home, against another key set and feed.
func offer(t *testing.T, o feed.UpdateOptions, keySet, feedData string) (feed.UpdateResult, error) {
	t.Helper()

	next := serveKeySet(t, keySet, feedData)
	next.Home, next.Keys = o.Home, o.Keys

	return feed.UpdateInUseWith(t.Context(), next)
}

// TestFeedReplayRefused (scan-engine §8.8 verification step 4, SEC-18): the highest accepted feed_version outlives
// the installed feed. An older signed feed is refused when the installed one is gone, and when a rotation made it
// invalid; the accepted version itself installs again.
func TestFeedReplayRefused(t *testing.T) {
	t.Run("installed feed removed", func(t *testing.T) {
		o := acceptFeed5(t)
		if err := os.Remove(localPath(o.Home)); err != nil {
			t.Fatal(err)
		}

		if _, err := offer(t, o, v01Set(t), string(signedFeed(t, 4, newFeedDate))); !errors.Is(err, feed.ErrDowngrade) {
			t.Errorf("feed 4 after feed 5: %v, want ErrDowngrade", err)
		}

		if _, err := os.Stat(localPath(o.Home)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused feed was installed: %v", err)
		}

		res, err := offer(t, o, v01Set(t), string(signedFeed(t, 5, newFeedDate)))
		if err != nil || res.Version != 5 || res.UpToDate {
			t.Errorf("feed 5 again: result %+v, error %v; want it installed", res, err)
		}

		if got := loadInUse(t, o.Keys, o.Home); got.Version != 5 || got.Source != feed.SourceUpdated {
			t.Errorf("selection: %+v, want the updated feed 5", got)
		}
	})

	t.Run("installed feed invalid after a rotation", func(t *testing.T) {
		o := acceptFeed5(t)

		_, err := offer(t, o, keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc("")), feedBy(t, key2(), key2ID, newFeedDate))
		if !errors.Is(err, feed.ErrDowngrade) {
			t.Errorf("feed 4 of the rotated key after feed 5: %v, want ErrDowngrade", err)
		}

		if keys, err := feed.KeysInUse(o.Keys, o.Home); err != nil || keys.Version() != 2 {
			t.Errorf("KeysInUse: version %d, error %v; want the rotated key set kept", keys.Version(), err)
		}
	})
}

// TestSelectionIgnoresReplayedFeed: a local feed that is older than the accepted one is reported as feed_invalid
// and the embedded feed is used, although the signature of the local one verifies.
func TestSelectionIgnoresReplayedFeed(t *testing.T) {
	o := acceptFeed5(t)
	putLocal(t, o.Home, signedFeed(t, 4, newFeedDate))

	base := loadInUse(t, o.Keys, t.TempDir())
	base.Codes = append([]string{"feed_invalid"}, base.Codes...)

	if diff := cmp.Diff(base, loadInUse(t, o.Keys, o.Home)); diff != "" {
		t.Errorf("selection with a replayed feed (-want +got):\n%s", diff)
	}
}

// TestUpdateRecordsAcceptedVersion: a feed that was installed before the version was recorded is recorded when the
// update finds it up to date.
func TestUpdateRecordsAcceptedVersion(t *testing.T) {
	o := acceptFeed5(t)
	if err := os.Remove(statePath(o.Home)); err != nil {
		t.Fatal(err)
	}

	if res, err := feed.UpdateInUseWith(t.Context(), o); err != nil || !res.UpToDate {
		t.Fatalf("the installed feed again: result %+v, error %v; want up to date", res, err)
	}

	if state, err := os.ReadFile(statePath(o.Home)); err != nil || string(state) != `{"feed_version":5}` {
		t.Errorf("state.json %q, error %v; want feed_version 5", state, err)
	}
}

// TestRootRenewal: a build that embeds the old and the new feed-root key accepts key sets of either; a later build
// that embeds only the new one refuses a key set of the old root, offered or kept.
func TestRootRenewal(t *testing.T) {
	const newRootID = "secruna-feed-root-2030-test"

	newRoot := testKey("secruna-feed-root-2030-TEST-ONLY-key-do-not-trust")
	newRootDoc := `{"kid":"` + newRootID + `","alg":"ed25519","purpose":"feed-root","public_key":"` + pub(newRoot) +
		`","not_before":"2026-06-01T00:00:00.000Z","not_after":"2031-05-31T00:00:00.000Z"}`

	certified := func(rootText, keySet string) *sign.FeedKeys {
		root, err := sign.ParseKeySet([]byte(rootText))
		if err != nil {
			t.Fatal(err)
		}

		keys, err := sign.CertifyFeedKeys(root, parseEnv(t, keySet))
		if err != nil {
			t.Fatal(err)
		}

		return keys
	}

	both := certified(strings.TrimSuffix(rootSetText(), "]}")+","+newRootDoc+"]}", v01Set(t))
	byOld := keySetEnv(t, rootKey(), rootKeyID, 2, key2Doc(""))
	byNew := keySetEnv(t, newRoot, newRootID, 3, key2Doc(""))

	next, err := both.Rotate(parseEnv(t, byOld))
	if err != nil || next.Version() != 2 {
		t.Fatalf("both roots, key set of the old root: version %d, error %v", next.Version(), err)
	}

	if next, err = next.Rotate(parseEnv(t, byNew)); err != nil || next.Version() != 3 {
		t.Fatalf("both roots, key set of the new root: version %d, error %v", next.Version(), err)
	}

	newOnly := certified(`{"schema":"secruna.keyset/v1","keys":[`+newRootDoc+`]}`, keySetEnv(t, newRoot, newRootID, 1, key2Doc("")))
	if keys, err := newOnly.Rotate(parseEnv(t, byOld)); keys != nil || !errors.Is(err, sign.ErrNotCertified) {
		t.Errorf("new root only, key set of the old root: keys %t, error %v; want ErrNotCertified", keys != nil, err)
	}

	o := serveKeySet(t, byOld, "")
	o.Keys = both

	if _, err := feed.UpdateKeySet(t.Context(), o, ""); err != nil {
		t.Fatal(err)
	}

	if keys, err := feed.KeysInUse(newOnly, o.Home); keys != nil || !errors.Is(err, feed.ErrState) {
		t.Errorf("new root only, kept key set of the old root: keys %t, error %v; want ErrState", keys != nil, err)
	}
}
