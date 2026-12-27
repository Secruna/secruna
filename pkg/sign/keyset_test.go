// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// Key sets with purpose and validity, and the feed key hierarchy (conventions §5.1 and §5.2,
// ADR 0012, ADR 0022; FR-1.14, SEC-7, SEC-18). Every key here is derived from a public label, as in dsse_test.go:
// they are test keys, their key ids carry the marker "test", and a build without the tag testkeys embeds none.

const (
	rootKeyID   = "secruna-feed-root-test"
	bundleKeyID = "test-bundle"

	schemaName = "keyset-v1" // schemas/keyset-v1.schema.json, embedded by pkg/schema

	rootFile = "keysets/testkeys/feed-root.json"
	feedFile = "keysets/testkeys/feed.dsse.json"

	rootNotAfter = "2030-12-31T23:59:59.999Z"
	issuedAt     = "2026-01-01T00:00:00.000Z"
	publishedAt  = "2026-11-18T09:00:00.000Z" // published_at of docs/examples/scan/feed.json
)

func rootKey() ed25519.PrivateKey   { return testKey("secruna-feed-root-TEST-ONLY-key-do-not-trust") }
func bundleKey() ed25519.PrivateKey { return testKey("secruna-bundle-TEST-ONLY-key-do-not-trust") }

// feedSetJSON is the payload of the envelope that the feed-root key signs: a key set with issued_at.
type feedSetJSON struct {
	IssuedAt string    `json:"issued_at,omitempty"`
	Keys     []keyJSON `json:"keys"`
	Note     string    `json:"note,omitempty"`
	Schema   string    `json:"schema"`
}

// rootSetText is the generator of keysets/testkeys/feed-root.json.
func rootSetText(t *testing.T) []byte {
	t.Helper()
	root := edKey(rootKeyID, "feed-root", rootKey())
	root.NotAfter = rootNotAfter
	return keySetJSON{
		Schema: "secruna.keyset/v1",
		Note:   "TEST feed-root key derived from a public seed; embedded only in builds with the tag testkeys.",
		Keys:   []keyJSON{root},
	}.text(t)
}

// certify returns the envelope of a key set with the given keys, signed with signer under keyID.
func certify(t *testing.T, signer ed25519.PrivateKey, keyID, issued string, keys ...keyJSON) []byte {
	t.Helper()
	payload, err := canon.Marshal(feedSetJSON{
		Schema: "secruna.keyset/v1", IssuedAt: issued, Keys: keys,
		Note: "TEST feed key set, signed by the TEST feed-root key; embedded only in builds with the tag testkeys.",
	})
	if err != nil {
		t.Fatalf("canonical key set: %v", err)
	}
	return []byte(signed(signer, keyID, KeySetPayloadType, payload).text(t) + "\n")
}

// feedSetText is the generator of keysets/testkeys/feed.dsse.json: the documented test key of the feed example.
func feedSetText(t *testing.T) []byte {
	t.Helper()
	return certify(t, rootKey(), rootKeyID, issuedAt, edKey(feedKeyID, "feed", feedKey()))
}

func mustRoot(t *testing.T) *KeySet {
	t.Helper()
	ks, err := ParseKeySet(rootSetText(t))
	if err != nil {
		t.Fatalf("ParseKeySet(root): %v", err)
	}
	return ks
}

// certifyKeys parses the envelope of a feed key set and certifies it under root.
func certifyKeys(root *KeySet, envelope []byte) (*FeedKeys, error) {
	env, err := ParseEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	return CertifyFeedKeys(root, env)
}

func mustFeedKeys(t *testing.T, keys ...keyJSON) *FeedKeys {
	t.Helper()
	fk, err := certifyKeys(mustRoot(t), certify(t, rootKey(), rootKeyID, issuedAt, keys...))
	if err != nil {
		t.Fatalf("CertifyFeedKeys: %v", err)
	}
	return fk
}

// feedAt returns a feed envelope with the given published_at ("" leaves the member out), signed with key.
func feedAt(t *testing.T, key ed25519.PrivateKey, keyID, published string) []byte {
	t.Helper()
	doc := map[string]any{"schema": "secruna.feed/v1", "feed_version": 1}
	if published != "" {
		doc["published_at"] = published
	}
	payload, err := canon.Marshal(doc)
	if err != nil {
		t.Fatalf("canonical feed: %v", err)
	}
	return []byte(signed(key, keyID, FeedPayloadType, payload).text(t))
}

// openFeed parses the envelope and releases its bytes through the certified feed verifier.
func openFeed(fk *FeedKeys, data []byte) ([]byte, string, error) {
	env, err := ParseEnvelope(data)
	if err != nil {
		return nil, "", err
	}
	return fk.Verify(env)
}

// TestFeedRejectsEachWithADistinctError is acceptance criterion 1: the five feed rejections. Each wraps
// the error named here and none of the other four.
func TestFeedRejectsEachWithADistinctError(t *testing.T) {
	t.Parallel()
	feed, bundle := edKey(feedKeyID, "feed", feedKey()), edKey(bundleKeyID, "bundle", bundleKey())
	revoked := edKey(revokedKeyID, "feed", revokedKey())
	revoked.RevokedAt = revokedAt
	fk := mustFeedKeys(t, feed, bundle, revoked)

	if payload, keyID, err := openFeed(fk, feedAt(t, feedKey(), feedKeyID, publishedAt)); err != nil || keyID != feedKeyID || len(payload) == 0 {
		t.Fatalf("positive control: key id %q, %d payload bytes, error %v; want the feed accepted", keyID, len(payload), err)
	}

	otherRoot := certify(t, bundleKey(), rootKeyID, issuedAt, feed) // names the root key id, signed by another key
	_, errOtherRoot := certifyKeys(mustRoot(t), otherRoot)
	_, errUnknownRoot := certifyKeys(mustRoot(t), certify(t, bundleKey(), "secruna-feed-root-other", issuedAt, feed))
	reject := func(key ed25519.PrivateKey, keyID, published string) error {
		payload, gotID, err := openFeed(fk, feedAt(t, key, keyID, published))
		if payload != nil || gotID != "" {
			t.Errorf("a rejected feed returned %d payload bytes and key id %q", len(payload), gotID)
		}
		return err
	}
	sentinels := []error{ErrWrongPurpose, ErrNotCertified, ErrSignedByRoot, ErrKeyNotValid, ErrKeyRevoked}
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{"a key of purpose bundle on a feed payload", reject(bundleKey(), bundleKeyID, publishedAt), ErrWrongPurpose},
		{"a feed key set signed by another key under the root key id", errOtherRoot, ErrNotCertified},
		{"a feed key set signed by a key that the root key set does not list", errUnknownRoot, ErrNotCertified},
		{"a feed signed directly by the root key", reject(rootKey(), rootKeyID, publishedAt), ErrSignedByRoot},
		{"a feed signed by the root key under the feed key id", reject(rootKey(), feedKeyID, publishedAt), ErrSignedByRoot},
		{"a feed signed by the root key under an unknown key id", reject(rootKey(), "secruna-feed-other", publishedAt), ErrSignedByRoot},
		{"published_at before not_before", reject(feedKey(), feedKeyID, "2025-12-31T23:59:59.999Z"), ErrKeyNotValid},
		{"published_at after not_after", reject(feedKey(), feedKeyID, "2028-01-01T00:00:00.000Z"), ErrKeyNotValid},
		{"a key revoked before published_at", reject(revokedKey(), revokedKeyID, publishedAt), ErrKeyRevoked},
	} {
		if test.err == nil {
			t.Errorf("%s: accepted, want %v", test.name, test.want)
			continue
		}
		t.Logf("%s: %v", test.name, test.err)
		for _, sentinel := range sentinels {
			if got := errors.Is(test.err, sentinel); got != errors.Is(test.want, sentinel) {
				t.Errorf("%s: errors.Is(%v) = %v; want only %v", test.name, sentinel, got, test.want)
			}
		}
	}

	// The limits of the interval and of the revocation: both ends of the validity are in, revoked_at is out.
	for published, want := range map[string]error{notBefore: nil, notAfter: nil} {
		if _, _, err := openFeed(fk, feedAt(t, feedKey(), feedKeyID, published)); !errors.Is(err, want) {
			t.Errorf("published_at %s: %v, want %v", published, err, want)
		}
	}
	if _, _, err := openFeed(fk, feedAt(t, revokedKey(), revokedKeyID, "2026-05-31T23:59:59.999Z")); !errors.Is(err, ErrKeyRevoked) {
		t.Errorf("a feed published before revoked_at: %v, want %v", err, ErrKeyRevoked)
	}
	if _, _, err := openFeed(fk, feedAt(t, revokedKey(), revokedKeyID, revokedAt)); !errors.Is(err, ErrKeyRevoked) {
		t.Errorf("a feed published at revoked_at: %v, want %v", err, ErrKeyRevoked)
	}
}

// TestFeedRevocationWithMultipleSignatures preserves rotation overlap without trusting revoked signatures.
func TestFeedRevocationWithMultipleSignatures(t *testing.T) {
	t.Parallel()
	revoked := edKey(revokedKeyID, "feed", revokedKey())
	revoked.RevokedAt = revokedAt
	before := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()), edKey(revokedKeyID, "feed", revokedKey()))
	after := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()), revoked)
	parse := func(k ed25519.PrivateKey, kid string) *Envelope {
		t.Helper()
		env, err := ParseEnvelope(feedAt(t, k, kid, "2026-05-31T23:59:59.999Z"))
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	old := parse(revokedKey(), revokedKeyID)
	live := parse(feedKey(), feedKeyID).signatures[0]
	bad := parse(bundleKey(), feedKeyID).signatures[0]
	for _, tc := range []struct {
		name string
		sigs []signature
		want error
	}{
		{"revoked only", old.signatures, ErrKeyRevoked},
		{"revoked first", []signature{old.signatures[0], live}, nil},
		{"revoked last", []signature{live, old.signatures[0]}, nil},
		{"invalid live signature", []signature{old.signatures[0], bad}, ErrKeyRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := *old
			env.signatures = tc.sigs
			original := append([]signature(nil), tc.sigs...)
			payload, kid, err := after.Verify(&env)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify: %v, want %v", err, tc.want)
			}
			at, checked, err := after.Check(&env)
			if !errors.Is(err, tc.want) || checked != kid {
				t.Fatalf("Check: key %q, error %v; want key %q, error %v", checked, err, kid, tc.want)
			}
			if tc.want != nil && (payload != nil || kid != "" || !at.IsZero()) {
				t.Fatal("revoked signature released verified data")
			}
			if tc.want == nil && (payload == nil || kid != feedKeyID || at.IsZero()) {
				t.Fatal("the unrevoked signature was not selected")
			}
			if !reflect.DeepEqual(env.signatures, original) {
				t.Fatal("verification mutated the envelope")
			}
			if _, _, err := before.Verify(&env); err != nil {
				t.Fatalf("the original key set must still accept the original signature: %v", err)
			}
		})
	}
}

// TestCertifyFeedKeysFailsClosed: a key set is used only after its envelope verifies under the root key set, with
// a key of purpose feed-root that is valid at issued_at; every other input gives no keys and ErrNotCertified.
func TestCertifyFeedKeysFailsClosed(t *testing.T) {
	t.Parallel()
	feed := edKey(feedKeyID, "feed", feedKey())
	good := certify(t, rootKey(), rootKeyID, issuedAt, feed)
	asFeedType := strings.Replace(string(good), KeySetPayloadType, FeedPayloadType, 1)
	feedPurposeRoot, err := ParseKeySet(keySetJSON{Schema: "secruna.keyset/v1", Keys: []keyJSON{edKey(rootKeyID, "feed", rootKey())}}.text(t))
	if err != nil {
		t.Fatal(err)
	}
	notKeySet, err := canon.Marshal(map[string]any{"schema": "secruna.keyset/v1", "issued_at": issuedAt, "keys": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		root     *KeySet
		envelope []byte
		want     error
	}{
		{"no root key set", nil, good, ErrUnknownKey},
		{"the root key has purpose feed, not feed-root", feedPurposeRoot, good, ErrWrongPurpose},
		{"another payload type", mustRoot(t), []byte(asFeedType), ErrPayloadType},
		{"no issued_at", mustRoot(t), certify(t, rootKey(), rootKeyID, "", feed), ErrNoTimestamp},
		{"issued_at before the root key is valid", mustRoot(t), certify(t, rootKey(), rootKeyID, "2025-06-01T00:00:00.000Z", feed), ErrKeyNotValid},
		{"issued_at after the root key expired", mustRoot(t), certify(t, rootKey(), rootKeyID, "2031-01-01T00:00:00.000Z", feed), ErrKeyNotValid},
		{"a signed payload that is no key set", mustRoot(t), []byte(signed(rootKey(), rootKeyID, KeySetPayloadType, notKeySet).text(t)), ErrKeySet},
	} {
		fk, err := certifyKeys(test.root, test.envelope)
		if fk != nil || !errors.Is(err, ErrNotCertified) || !errors.Is(err, test.want) {
			t.Errorf("%s: keys %v, error %v; want no keys, %v and %v", test.name, fk != nil, err, ErrNotCertified, test.want)
		}
	}
	if fk, err := CertifyFeedKeys(mustRoot(t), nil); fk != nil || !errors.Is(err, ErrNotCertified) {
		t.Errorf("no envelope: keys %v, error %v; want no keys and %v", fk != nil, err, ErrNotCertified)
	}

	var none *FeedKeys
	env, err := ParseEnvelope(feedAt(t, feedKey(), feedKeyID, publishedAt))
	if err != nil {
		t.Fatal(err)
	}
	if at, keyID, err := none.Check(env); !errors.Is(err, ErrNotCertified) || !at.IsZero() || keyID != "" {
		t.Errorf("Check without certified keys: %v, %q, %v; want %v", at, keyID, err, ErrNotCertified)
	}
	if _, _, err := none.Verify(env); !errors.Is(err, ErrNotCertified) {
		t.Errorf("Verify without certified keys: %v, want %v", err, ErrNotCertified)
	}
}

// TestFeedCheckFailsClosed: a feed without a usable published_at, of another payload type or with a payload that
// is not canonical JSON is rejected before any key is asked.
func TestFeedCheckFailsClosed(t *testing.T) {
	t.Parallel()
	fk := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()))
	twice := []byte(`{"published_at":"2028-01-01T00:00:00.000Z","published_at":"` + publishedAt + `","schema":"secruna.feed/v1"}`)
	for _, test := range []struct {
		name string
		data []byte
		want error
	}{
		{"no published_at", feedAt(t, feedKey(), feedKeyID, ""), ErrNoTimestamp},
		{"published_at without milliseconds", feedAt(t, feedKey(), feedKeyID, "2026-11-18T09:00:00Z"), ErrNoTimestamp},
		{"published_at with an offset", feedAt(t, feedKey(), feedKeyID, "2026-11-18T09:00:00.000+01:00"), ErrNoTimestamp},
		{"published_at twice", []byte(signed(feedKey(), feedKeyID, FeedPayloadType, twice).text(t)), ErrNoTimestamp},
		{"a payload that is not JSON", []byte(signed(feedKey(), feedKeyID, FeedPayloadType, []byte("feed")).text(t)), ErrNoTimestamp},
		{"the payload type of a key set", certify(t, feedKey(), feedKeyID, publishedAt), ErrPayloadType},
	} {
		if payload, keyID, err := openFeed(fk, test.data); payload != nil || keyID != "" || !errors.Is(err, test.want) {
			t.Errorf("%s: %d payload bytes, key id %q, error %v; want none and %v", test.name, len(payload), keyID, err, test.want)
		}
	}
	if at, keyID, err := fk.Check(nil); err == nil || !at.IsZero() || keyID != "" {
		t.Errorf("no envelope: %v, %q, %v; want an error", at, keyID, err)
	}
}

// TestUnknownAlgorithm retains unknown-algorithm rejection and rejects an invalid P-256 signature.
func TestUnknownAlgorithm(t *testing.T) {
	t.Parallel()
	p256 := buildKeySet(t).Keys[3]
	if p256.Alg != algP256 {
		t.Fatalf("generator: key %q has algorithm %q", p256.Kid, p256.Alg)
	}
	fk := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()), p256)
	_, _, err := openFeed(fk, feedAt(t, feedKey(), p256KeyID, publishedAt))
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("invalid P-256 signature: %v; want %v", err, ErrSignatureMismatch)
	}
	if _, _, err := openFeed(fk, feedAt(t, feedKey(), feedKeyID, publishedAt)); err != nil {
		t.Errorf("the ed25519 key beside the ecdsa-p256-sha256 key: %v, want the feed accepted", err)
	}
	rsa := edKey("test-rsa", "feed", feedKey())
	rsa.Alg = "rsa-pss-sha256"
	if fk, err := certifyKeys(mustRoot(t), certify(t, rootKey(), rootKeyID, issuedAt, rsa)); fk != nil || !errors.Is(err, ErrKeySet) {
		t.Errorf("a key set with an unknown algorithm: keys %v, error %v; want no keys and %v", fk != nil, err, ErrKeySet)
	}
}

// TestTestKeyFiles: the two files that a build with the tag testkeys embeds are what the generators above write
// (tools/go test ./pkg/sign -run TestTestKeyFiles -update rewrites them), every key id in them carries the marker
// "test", and the feed example of the design verifies through them: root key set, certified feed key set, feed.
func TestTestKeyFiles(t *testing.T) {
	t.Parallel()
	for file, want := range map[string][]byte{rootFile: rootSetText(t), feedFile: feedSetText(t)} {
		if flag.Lookup("update").Value.String() == "true" {
			if err := os.WriteFile(file, want, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(readFile(t, file), want) {
			t.Errorf("%s is not what its generator writes; run the test with -update", file)
		}
	}
	root, err := ParseKeySet(readFile(t, rootFile))
	if err != nil {
		t.Fatalf("ParseKeySet(%s): %v", rootFile, err)
	}
	fk, err := certifyKeys(root, readFile(t, feedFile))
	if err != nil {
		t.Fatalf("CertifyFeedKeys(%s): %v", feedFile, err)
	}
	for _, ks := range []*KeySet{root, fk.feed} {
		for _, k := range ks.keys {
			if !strings.Contains(k.id, "test") {
				t.Errorf("key id %q of a test key file has no marker \"test\"", k.id)
			}
		}
	}
	payload, keyID, err := openFeed(fk, readFile(t, exampleDir+"feed.dsse.json"))
	if err != nil || keyID != feedKeyID {
		t.Fatalf("feed.dsse.json through the test key files: key id %q, error %v", keyID, err)
	}
	want, err := canon.Transform(readFile(t, exampleDir+"feed.json"))
	if err != nil || !bytes.Equal(payload, want) {
		t.Errorf("the verified payload is not the canonical form of feed.json (%v)", err)
	}
	t.Logf("feed.dsse.json verified with key id %s, certified by %s", keyID, rootKeyID)
}

// TestEmbeddedFeedKeys: a build without the tag testkeys embeds release key sets that list no test key, or no key
// set, and rejects the test-signed feed example either way; a build with the tag
// (tools/go test -tags testkeys ./pkg/sign) embeds the test key files and verifies the feed example.
func TestEmbeddedFeedKeys(t *testing.T) {
	t.Parallel()
	fk, err := EmbeddedFeedKeys()
	if !keysets.TestKeys && keysets.FeedRoot() != "" {
		if err != nil || fk == nil {
			t.Fatalf("release certification: %v", err)
		}
		for name, ks := range map[string]*KeySet{"root": fk.root, "feed": fk.feed} {
			if err := CheckRelease(ks); err != nil {
				t.Errorf("release %s key set: %v, want no test key", name, err)
			}
		}
		if payload, _, err := openFeed(fk, readFile(t, exampleDir+"feed.dsse.json")); payload != nil || !errors.Is(err, ErrUnknownKey) {
			t.Errorf("the test-signed feed example in a release build: payload %v, error %v; want none and %v", payload != nil, err, ErrUnknownKey)
		}
		return
	}
	if !keysets.TestKeys {
		if fk != nil || !errors.Is(err, ErrNoEmbeddedKeys) {
			t.Errorf("a build without test keys: keys %v, error %v; want no keys and %v", fk != nil, err, ErrNoEmbeddedKeys)
		}
		if _, _, err := openFeed(fk, readFile(t, exampleDir+"feed.dsse.json")); !errors.Is(err, ErrNotCertified) {
			t.Errorf("the feed example in a build without test keys: %v, want %v", err, ErrNotCertified)
		}
		t.Log("no embedded key set: the feed example is rejected")
		return
	}
	if err != nil {
		t.Fatalf("EmbeddedFeedKeys with the tag testkeys: %v", err)
	}
	if _, keyID, err := openFeed(fk, readFile(t, exampleDir+"feed.dsse.json")); err != nil || keyID != feedKeyID {
		t.Errorf("the feed example with the embedded test keys: key id %q, error %v", keyID, err)
	}
	t.Logf("embedded test key set: the feed example verifies with key id %s", feedKeyID)
}

// TestEmbeddedRootRejectsOtherSigner is the second case of acceptance criterion 1 against the embedded root key
// set rather than one built by the test: with the tag testkeys the text that the build embeds
// (keysets.FeedRoot), without it the committed file that such a build embeds (keysets_test.go proves they are
// the same). A feed key set signed by another key, under the root key id or under another one, is not certified;
// the embedded envelope is (positive control).
func TestEmbeddedRootRejectsOtherSigner(t *testing.T) {
	t.Parallel()
	rootText, feedText := readFile(t, rootFile), readFile(t, feedFile)
	if keysets.TestKeys {
		rootText, feedText = []byte(keysets.FeedRoot()), []byte(keysets.FeedKeySet())
	}
	root, err := ParseKeySet(rootText)
	if err != nil {
		t.Fatalf("ParseKeySet(embedded root): %v", err)
	}
	if _, err := certifyKeys(root, feedText); err != nil {
		t.Fatalf("positive control: the embedded feed key set under the embedded root: %v", err)
	}
	feed := edKey(feedKeyID, "feed", feedKey())
	for name, envelope := range map[string][]byte{
		"another key under the root key id": certify(t, bundleKey(), rootKeyID, issuedAt, feed),
		"another key under another key id":  certify(t, bundleKey(), "secruna-feed-root-other", issuedAt, feed),
		"the feed key itself":               certify(t, feedKey(), feedKeyID, issuedAt, feed),
	} {
		if fk, err := certifyKeys(root, envelope); fk != nil || !errors.Is(err, ErrNotCertified) {
			t.Errorf("%s: keys %v, error %v; want no keys and %v", name, fk != nil, err, ErrNotCertified)
		}
	}
}

// TestNoEnvironmentSwitch is acceptance criterion 3: no non-test Go file under pkg/sign reads the environment,
// so no variable changes the embedded key set (SEC-7).
func TestNoEnvironmentSwitch(t *testing.T) {
	t.Parallel()
	var files []string
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files = append(files, filepath.ToSlash(path))
		text := string(readFile(t, path))
		// The names are split, so that a plain grep for them over pkg/sign finds nothing, this file included.
		for _, banned := range []string{"os." + "Getenv", "os." + "LookupEnv", "os." + "Environ", "syscall." + "Getenv", "SECRUNA_" + "TEST_"} {
			if strings.Contains(text, banned) {
				t.Errorf("%s contains %q", path, banned)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"keyset.go", "keysets/release.go", "keysets/testkeys.go", "verify.go"} {
		if !strings.Contains("\n"+strings.Join(files, "\n")+"\n", "\n"+want+"\n") {
			t.Errorf("%s was not read (files: %v), so the grep proves nothing", want, files)
		}
	}
	t.Logf("%d Go files under pkg/sign, none reads the environment", len(files))
}

// TestKeySetSchema is acceptance criterion 4, with TestEverySchemaIsMetaValid of pkg/schema, which meta-validates
// every file of schemas/: the example key set of the design and the key sets of this package validate against
// schemas/keyset-v1.schema.json, the feed-root key sets (test and release) included: the schema lists the
// purpose feed-root (conventions §5.2, ADR 0022).
func TestKeySetSchema(t *testing.T) {
	t.Parallel()
	var env envJSON
	if err := json.Unmarshal(readFile(t, feedFile), &env); err != nil {
		t.Fatal(err)
	}
	feedSet, err := decodeBase64(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{exampleDir + "test-keyset.json", vectorKeySet, feedFile, rootFile, "keysets/feed-root.json"} {
		doc := feedSet // the payload of the envelope
		if file != feedFile {
			doc = readFile(t, file)
		}
		if err := schema.Validate(schemaName, doc); err != nil {
			t.Errorf("%s: %v, want it valid", file, err)
		}
		t.Logf("valid against %s: %s", schemaName, file)
	}
	unknownMember := bytes.Replace(feedSet, []byte(`"schema"`), []byte(`"private_key":"x","schema"`), 1)
	if err := schema.Validate(schemaName, unknownMember); err == nil {
		t.Error("a key set with an unknown member validates")
	}
	if _, err := LoadKeySet(readFile(t, rootFile)); err != nil {
		t.Errorf("LoadKeySet(%s): %v, want the feed-root key set loaded", rootFile, err)
	}
	unknownPurpose := bytes.Replace(readFile(t, rootFile), []byte(`"feed-root"`), []byte(`"device-root"`), 1)
	if err := schema.Validate(schemaName, unknownPurpose); err == nil {
		t.Error("a key set with an unknown purpose validates")
	}
}

// FuzzFeedKeys: CertifyFeedKeys and Check do not panic on any envelope, an error comes with no keys, no time and
// no key id, and an accepted feed names a key of the certified key set and gives its payload through Verify. The
// member version is also read from the bare input: a version is never negative, and never comes with an error.
func FuzzFeedKeys(f *testing.F) {
	root, err := ParseKeySet(readFileF(f, rootFile))
	if err != nil {
		f.Fatal(err)
	}
	fk, err := certifyKeys(root, readFileF(f, feedFile))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(readFileF(f, feedFile))
	f.Add(readFileF(f, exampleDir+"feed.dsse.json"))
	for _, envelope := range buildVectorsForFuzz(f) {
		f.Add([]byte(envelope))
	}
	for _, payload := range []string{
		`{"version":2}`, `{"version":-1}`, `{"version":null}`, `{"version":1.5}`, `{"version":99999999999999999999}`,
		`{"keys":[],"version":1,"version":2}`, `[]`, `null`,
	} {
		f.Add([]byte(payload))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if version, rest, err := splitVersion(data); version < 0 || err != nil && (version != 0 || rest != nil) {
			t.Errorf("splitVersion: version %d, %d bytes, error %v", version, len(rest), err)
		}
		env, err := ParseEnvelope(data)
		if err != nil {
			return
		}
		if keys, err := CertifyFeedKeys(root, env); (keys == nil) == (err == nil) {
			t.Errorf("CertifyFeedKeys: keys %v with error %v", keys != nil, err)
		}
		at, keyID, err := fk.Check(env)
		if err != nil {
			if !at.IsZero() || keyID != "" {
				t.Errorf("Check: time %v and key id %q with error %v", at, keyID, err)
			}
			return
		}
		if payload, verified, err := fk.Verify(env); err != nil || verified != keyID || fk.feed.find(keyID) == nil || payload == nil {
			t.Errorf("an accepted feed: Verify gives key id %q and error %v, Check gave %q", verified, err, keyID)
		}
	})
}

// The certified feed API must release bytes without a separate advisory Check or caller-selected time.
func TestFeedVerifyBindsPayload(t *testing.T) {
	t.Parallel()
	revoked := edKey(revokedKeyID, "feed", revokedKey())
	revoked.RevokedAt = revokedAt
	fk := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()), revoked)
	for _, tc := range []struct {
		name, at, kid string
		signer        ed25519.PrivateKey
		want          error
	}{
		{"valid", publishedAt, feedKeyID, feedKey(), nil},
		{"before validity", "2025-12-31T23:59:59.999Z", feedKeyID, feedKey(), ErrKeyNotValid},
		{"after validity", "2028-01-01T00:00:00.000Z", feedKeyID, feedKey(), ErrKeyNotValid},
		{"revoked", publishedAt, revokedKeyID, revokedKey(), ErrKeyRevoked},
		{"missing timestamp", "", feedKeyID, feedKey(), ErrNoTimestamp},
		{"root signer", publishedAt, rootKeyID, rootKey(), ErrSignedByRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, err := ParseEnvelope(feedAt(t, tc.signer, tc.kid, tc.at))
			if err != nil {
				t.Fatal(err)
			}
			payload, id, err := fk.Verify(env)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify: %v, want %v", err, tc.want)
			}
			if err != nil && (payload != nil || id != "") {
				t.Fatal("rejected payload escaped")
			}
			if err == nil && (len(payload) == 0 || id != tc.kid) {
				t.Fatal("accepted payload missing")
			}
		})
	}
	env, err := ParseEnvelope([]byte(signed(feedKey(), feedKeyID, KeySetPayloadType,
		[]byte(`{"published_at":"2026-11-18T09:00:00.000Z"}`)).text(t)))
	if err != nil {
		t.Fatal(err)
	}
	if payload, id, err := fk.Verify(env); !errors.Is(err, ErrPayloadType) || payload != nil || id != "" {
		t.Fatalf("other payload type: %v", err)
	}
	for _, absent := range []*FeedKeys{nil, {}} {
		if payload, id, err := absent.Verify(env); !errors.Is(err, ErrNotCertified) || payload != nil || id != "" {
			t.Fatalf("absent certification: %v", err)
		}
	}
	for method := range reflect.TypeFor[*FeedKeys]().Methods() {
		for i := range method.Type.NumOut() {
			if method.Type.Out(i) == reflect.TypeFor[*KeySet]() {
				t.Fatal("certified keys escape through " + method.Name)
			}
		}
	}
}

// secruna.keyset/v1 key sets with purposes, validity and revocation, and envelopes with several
// signatures (conventions §5.1 and §5.2, policy-language C.4, ADR 0012; FR-4.4, FR-2.5). The keys of Accept
// and VerifyRotation below come from public labels that no example uses, so no build marks them as test keys;
// testkeys_test.go covers the marked keys of the examples.

const (
	bundleExampleKeySet = "../../docs/examples/bundle/test-keyset.json"
	auditExampleKeySet  = "../../docs/examples/audit/test-keyset.json"
	bundleExampleKeyID  = "org_01jcz8p4m2n6q8r0s2t4v6w8x0-bundle-1"
	auditExampleKeyID   = "secruna-audit-TEST"

	bundleType = "application/vnd.secruna.bundle.v1+json"
	artefactAt = "2026-11-22T12:00:00.000Z" // the timestamp of the artefacts of these tests
)

// orgKey is a key of these tests, derived from a public label that no example and no mark uses.
func orgKey(name string) ed25519.PrivateKey {
	return testKey("keyset-" + name + "-TEST-ONLY-key-do-not-trust")
}

// orgEdKey is the key set entry of orgKey(name) with the key id "test-<name>".
func orgEdKey(name, purpose string) keyJSON { return edKey("test-"+name, purpose, orgKey(name)) }

// withTimes returns k with another not_after and revoked_at; "" keeps the value.
func withTimes(k keyJSON, notAfter, revoked string) keyJSON {
	if notAfter != "" {
		k.NotAfter = notAfter
	}
	if revoked != "" {
		k.RevokedAt = revoked
	}
	return k
}

func setText(t *testing.T, keys ...keyJSON) []byte {
	t.Helper()
	return keySetJSON{Schema: "secruna.keyset/v1", Keys: keys}.text(t)
}

// loadSet returns the key set of the keys, read by LoadKeySet.
func loadSet(t *testing.T, keys ...keyJSON) *KeySet {
	t.Helper()
	ks, err := LoadKeySet(setText(t, keys...))
	if err != nil {
		t.Fatalf("LoadKeySet: %v", err)
	}
	return ks
}

// signer is one signature of multiSigned: the key orgKey(name) under the key id "test-<name>". A broken signer
// signs another payload, so its signature does not verify.
type signer struct {
	name   string
	broken bool
}

// multiSigned returns the parsed envelope of payload with one signature per signer, in the given order.
func multiSigned(t *testing.T, payloadType string, payload []byte, signers ...signer) *Envelope {
	t.Helper()
	env := envJSON{PayloadType: payloadType, Payload: b64(payload), Signatures: []sigJSON{}}
	for _, s := range signers {
		signedBytes := payload
		if s.broken {
			signedBytes = append(bytes.Clone(payload), ' ')
		}
		sig := ed25519.Sign(orgKey(s.name), refPAE(payloadType, signedBytes))
		env.Signatures = append(env.Signatures, sigJSON{KeyID: "test-" + s.name, Sig: b64(sig)})
	}
	parsed, err := ParseEnvelope([]byte(env.text(t)))
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	return parsed
}

// artefact is the canonical payload of a bundle created at artefactAt.
func artefact(t *testing.T) []byte {
	t.Helper()
	payload, err := canon.Marshal(map[string]any{"schema": "secruna.bundle/v1", "created_at": artefactAt})
	if err != nil {
		t.Fatalf("canonical bundle: %v", err)
	}
	return payload
}

// timestamped is the canonical payload of a document of kind (its schema is secruna.<kind>/v1) whose timestamp
// member is at.
func timestamped(t *testing.T, kind, member, at string) []byte {
	t.Helper()
	payload, err := canon.Marshal(map[string]any{"schema": "secruna." + kind + "/v1", member: at})
	if err != nil {
		t.Fatalf("canonical timestamped payload: %v", err)
	}
	return payload
}

// ecKey is the key set entry of an ECDSA key on curve, as SubjectPublicKeyInfo DER.
func ecKey(t *testing.T, kid string, curve elliptic.Curve) keyJSON {
	t.Helper()
	seed := sha512.Sum512([]byte(kid + "-TEST-ONLY-key-do-not-trust"))
	priv, err := ecdsa.ParseRawPrivateKey(curve, seed[:(curve.Params().BitSize+7)/8])
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("SubjectPublicKeyInfo: %v", err)
	}
	return keyJSON{Alg: "ecdsa-p256-sha256", Kid: kid, NotAfter: notAfter, NotBefore: notBefore, PublicKey: b64(der), Purpose: "bundle"}
}

// TestLoadExampleKeySets: the key sets of the bundle and audit examples parse
// and validate as secruna.keyset/v1.
func TestLoadExampleKeySets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file, kid string
		purpose   Purpose
	}{
		{bundleExampleKeySet, bundleExampleKeyID, PurposeBundle},
		{auditExampleKeySet, auditExampleKeyID, PurposeAudit},
	} {
		ks, err := LoadKeySet(readFile(t, tc.file))
		if err != nil {
			t.Errorf("%s: %v, want a valid key set", tc.file, err)
			continue
		}
		if len(ks.keys) != 1 || ks.keys[0].id != tc.kid || ks.keys[0].purpose != tc.purpose || ks.keys[0].alg != algEd25519 {
			t.Errorf("%s: keys %+v, want the one ed25519 key %q of purpose %s", tc.file, ks.keys, tc.kid, tc.purpose)
			continue
		}
		t.Logf("%s: parsed and valid; key %q, purpose %s, alg %s", tc.file, ks.keys[0].id, ks.keys[0].purpose, ks.keys[0].alg)
	}
}

// TestLoadKeySetValidates: LoadKeySet accepts what policy-language C.4 allows and nothing else; every
// rejection wraps ErrKeySet, returns no key set and does not echo the input.
func TestLoadKeySetValidates(t *testing.T) {
	t.Parallel()
	good := orgEdKey("bundle-1", "bundle")
	many := make([]keyJSON, 17)
	for i := range many {
		many[i] = orgEdKey(fmt.Sprintf("bundle-%d", i), "bundle")
	}
	edPub, _ := orgKey("bundle-1").Public().(ed25519.PublicKey)
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	mod := func(f func(*keyJSON)) []byte {
		k := good
		f(&k)
		return setText(t, k)
	}
	withMember := func(name, value string) []byte {
		return bytes.Replace(setText(t, good), []byte(`"keys"`), []byte(`"`+name+`": "`+value+`", "keys"`), 1)
	}
	for _, tc := range []struct {
		name  string
		text  []byte
		valid bool
	}{
		{"one ed25519 key", setText(t, good), true},
		{"ecdsa-p256-sha256 key as SubjectPublicKeyInfo DER", setText(t, ecKey(t, "test-bundle-p256", elliptic.P256())), true},
		{"16 keys", setText(t, many[:16]...), true},
		{"revoked_at", mod(func(k *keyJSON) { k.RevokedAt = revokedAt }), true},
		{"org_id", withMember("org_id", "org_01jcz8p4m2n6q8r0s2t4v6w8x0"), true},
		{"issued_at", withMember("issued_at", artefactAt), true},
		{"17 keys", setText(t, many...), false},
		{"no key", setText(t), false},
		{"purpose device", mod(func(k *keyJSON) { k.Purpose = "device" }), false},
		{"purpose feed-root", mod(func(k *keyJSON) { k.Purpose = "feed-root" }), true}, // conventions §5.2, ADR 0022
		{"purpose absent", mod(func(k *keyJSON) { k.Purpose = "" }), false},
		{"kid with a space", mod(func(k *keyJSON) { k.Kid = "test bundle1" }), false},
		{"kid of 97 characters", mod(func(k *keyJSON) { k.Kid = strings.Repeat("k", 97) }), false},
		{"unknown algorithm", mod(func(k *keyJSON) { k.Alg = "rsa-pss" }), false},
		{"ed25519 key of 31 bytes", mod(func(k *keyJSON) { k.PublicKey = b64(edPub[:31]) }), false},
		{"ed25519 key as SubjectPublicKeyInfo", mod(func(k *keyJSON) { k.PublicKey = b64(edSPKI) }), false},
		{"ecdsa key of 32 raw bytes", mod(func(k *keyJSON) { k.Alg = "ecdsa-p256-sha256" }), false},
		{"ecdsa key on P-384", setText(t, ecKey(t, "test-bundle-p384", elliptic.P384())), false},
		{"ecdsa key given as ed25519", mod(func(k *keyJSON) { k.PublicKey = ecKey(t, "test-bundle-p256", elliptic.P256()).PublicKey }), false},
		{"not_after before not_before", mod(func(k *keyJSON) { k.NotAfter = "2025-12-31T23:59:59.999Z" }), false},
		{"not_after without milliseconds", mod(func(k *keyJSON) { k.NotAfter = "2027-12-31T23:59:59Z" }), false},
		{"revoked_at not a timestamp", mod(func(k *keyJSON) { k.RevokedAt = "yesterday" }), false},
		{"org_id not an organisation id", withMember("org_id", "acme"), false},
		{"issued_at not a timestamp", withMember("issued_at", "yesterday"), false},
		{"note of 301 characters", withMember("note", strings.Repeat("n", 301)), false},
		{"unknown member", withMember("private_key", "yesterday"), false},
		{"not JSON", []byte(`{"schema":`), false},
		{"absent", nil, false},
	} {
		ks, err := LoadKeySet(tc.text)
		switch {
		case tc.valid && (err != nil || ks == nil):
			t.Errorf("%s: %v, want a valid key set", tc.name, err)
		case !tc.valid && (err == nil || ks != nil || !errors.Is(err, ErrKeySet)):
			t.Errorf("%s: key set %v, error %v; want no key set and ErrKeySet", tc.name, ks, err)
		case err != nil && (strings.Contains(err.Error(), "yesterday") || strings.Contains(err.Error(), "acme") || strings.Contains(err.Error(), "test bundle1")):
			t.Errorf("%s: the error echoes the input: %v", tc.name, err)
		}
	}
}

// TestLoadKeySetNamesTheFailedSchemaRule: the error of a key set that only the schema refuses names the place and the
// rule, so that an operator finds the entry, and never the value.
func TestLoadKeySetNamesTheFailedSchemaRule(t *testing.T) {
	t.Parallel()
	good, spaced := orgEdKey("bundle-1", "bundle"), orgEdKey("bundle-2", "bundle")
	spaced.Kid = "secret value"
	withMember := func(name, value string) []byte {
		return bytes.Replace(setText(t, good), []byte(`"keys"`), []byte(`"`+name+`": "`+value+`", "keys"`), 1)
	}
	for _, tc := range []struct {
		name, value, want string
		text              []byte
	}{
		{"kid with a space", spaced.Kid, "/keys/1/kid (pattern)", setText(t, good, spaced)},
		{"org_id", "acme", "/org_id (pattern)", withMember("org_id", "acme")},
		{"issued_at", "yesterday", "/issued_at (pattern)", withMember("issued_at", "yesterday")},
		{"note", "nnn", "/note (maxLength)", withMember("note", strings.Repeat("n", 301))},
	} {
		ks, err := LoadKeySet(tc.text)
		if ks != nil || !errors.Is(err, ErrKeySet) || Rejection(err) != "schema_invalid" {
			t.Errorf("%s: key set %v, error %v; want no key set and ErrKeySet", tc.name, ks, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.value) {
			t.Errorf("%s: %v, want it to name %s and not the value", tc.name, err, tc.want)
		}
	}
}

// TestAcceptPurposeValidityRevocation: Accept takes the purpose from the payload
// type, and accepts a signature only from a key of that purpose that is valid at the artefact's timestamp and not
// revoked then. The first three cases are the basic ones: purpose, validity and revocation.
func TestAcceptPurposeValidityRevocation(t *testing.T) {
	t.Parallel()
	ks := loadSet(t,
		orgEdKey("bundle-1", "bundle"),
		orgEdKey("feed-1", "feed"),
		withTimes(orgEdKey("bundle-expired", "bundle"), "2026-06-30T23:59:59.999Z", ""),
		withTimes(orgEdKey("bundle-revoked", "bundle"), "", revokedAt),
	)
	for _, tc := range []struct {
		name, signer, payloadType, timestamp string // timestamp is created_at of the signed bundle
		want                                 error
	}{
		{"valid signature by a feed key on a bundle payload type", "feed-1", bundleType, artefactAt, ErrWrongPurpose},
		{"key whose not_after precedes the artefact timestamp", "bundle-expired", bundleType, artefactAt, ErrKeyNotValid},
		{"key revoked before the artefact timestamp", "bundle-revoked", bundleType, artefactAt, ErrKeyRevoked},
		{"key revoked at the artefact timestamp", "bundle-revoked", bundleType, revokedAt, ErrKeyRevoked},
		{"key whose not_before follows the artefact timestamp", "bundle-1", bundleType, "2025-12-31T23:59:59.999Z", ErrKeyNotValid},
		{"key id not in the key set", "bundle-9", bundleType, artefactAt, ErrUnknownKey},
		{"unknown payload type", "bundle-1", "application/vnd.secruna.other.v1+json", artefactAt, ErrPayloadType},
		{"key set payload type, which only VerifyRotation takes", "bundle-1", KeySetPayloadType, artefactAt, ErrPayloadType},
		{"feed payload type, which only certified FeedKeys take", "feed-1", feedType, artefactAt, ErrPayloadType},
		{"release digest payload type, which only certified FeedKeys take", "feed-1", ReleaseDigestsPayloadType, artefactAt, ErrPayloadType},
		{"bundle key within its validity", "bundle-1", bundleType, artefactAt, nil},
		{"key revoked after the artefact timestamp", "bundle-revoked", bundleType, "2026-05-31T23:59:59.999Z", nil},
		{"key at its not_after", "bundle-expired", bundleType, "2026-06-30T23:59:59.999Z", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := timestamped(t, "bundle", "created_at", tc.timestamp)
			if tc.payloadType == feedType || tc.payloadType == ReleaseDigestsPayloadType {
				body = timestamped(t, "feed", "published_at", tc.timestamp)
			}
			env := multiSigned(t, tc.payloadType, body, signer{name: tc.signer})
			payload, kid, err := Accept(env, ks)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || payload != nil || kid != "" {
					t.Fatalf("payload %d bytes, key %q, error %v; want no payload and %v", len(payload), kid, err, tc.want)
				}
				t.Logf("rejected: %v", err)
				return
			}
			if err != nil || !bytes.Equal(payload, body) || kid != "test-"+tc.signer {
				t.Fatalf("payload %d bytes, key %q, error %v; want the payload, signed by %q", len(payload), kid, err, "test-"+tc.signer)
			}
		})
	}
	env := multiSigned(t, bundleType, artefact(t), signer{name: "bundle-1"})
	if payload, kid, err := Accept(env, nil); !errors.Is(err, ErrKeySet) || payload != nil || kid != "" {
		t.Errorf("no key set: %v, want ErrKeySet", err)
	}
	if payload, kid, err := Accept(nil, ks); !errors.Is(err, ErrNoSignatures) || payload != nil || kid != "" {
		t.Errorf("no envelope: %v, want ErrNoSignatures", err)
	}
}

// TestAcceptMultipleSignatures: one accepted signature suffices, the first accepted signature names the key, and
// an envelope without an accepted signature is rejected with the reason of every signature.
func TestAcceptMultipleSignatures(t *testing.T) {
	t.Parallel()
	ks := loadSet(t,
		orgEdKey("bundle-1", "bundle"),
		orgEdKey("bundle-2", "bundle"),
		orgEdKey("feed-1", "feed"),
		withTimes(orgEdKey("bundle-expired", "bundle"), "2026-06-30T23:59:59.999Z", ""),
		withTimes(orgEdKey("bundle-revoked", "bundle"), "", revokedAt),
	)
	for _, tc := range []struct {
		name    string
		signers []signer
		kid     string
		want    []error
	}{
		{"revoked key, then a valid key", []signer{{name: "bundle-revoked"}, {name: "bundle-1"}}, "test-bundle-1", nil},
		{"unknown key, then a valid key", []signer{{name: "bundle-9"}, {name: "bundle-2"}}, "test-bundle-2", nil},
		{"broken signature, then a valid key", []signer{{name: "bundle-1", broken: true}, {name: "bundle-2"}}, "test-bundle-2", nil},
		{"two valid keys: the first names the key", []signer{{name: "bundle-2"}, {name: "bundle-1"}}, "test-bundle-2", nil},
		{"revoked and expired keys", []signer{{name: "bundle-revoked"}, {name: "bundle-expired"}}, "", []error{ErrKeyRevoked, ErrKeyNotValid}},
		{"feed key and unknown key", []signer{{name: "feed-1"}, {name: "bundle-9"}}, "", []error{ErrWrongPurpose, ErrUnknownKey}},
		{"broken signatures of two valid keys", []signer{{name: "bundle-1", broken: true}, {name: "bundle-2", broken: true}}, "", []error{ErrSignatureMismatch}},
	} {
		env := multiSigned(t, bundleType, artefact(t), tc.signers...)
		payload, kid, err := Accept(env, ks)
		if tc.want == nil {
			if err != nil || payload == nil || kid != tc.kid {
				t.Errorf("%s: key %q, error %v; want accepted by %q", tc.name, kid, err, tc.kid)
			}
			continue
		}
		if err == nil || payload != nil || kid != "" {
			t.Errorf("%s: key %q, error %v; want rejected", tc.name, kid, err)
			continue
		}
		for _, reason := range tc.want {
			if !errors.Is(err, reason) {
				t.Errorf("%s: %v, want it to name %v", tc.name, err, reason)
			}
		}
	}
}

// TestAcceptBindsPayloadTimestamp checks key validity and revocation at the timestamp member of the payload, for every
// accepted payload type.
func TestAcceptBindsPayloadTimestamp(t *testing.T) {
	t.Parallel()
	for _, typ := range []struct{ kind, purpose, member string }{
		{"bundle", "bundle", "created_at"},
		{"membership", "bundle", "issued_at"},
		{"licence", "licence", "issued_at"},
		{"checkpoint", "audit", "created_at"},
		{"audit-export", "audit", "created_at"},
		{"evidence-manifest", "audit", "generated_at"},
		{"deletion-statement", "audit", "completed_at"},
	} {
		t.Run(typ.kind, func(t *testing.T) {
			t.Parallel()
			key := orgEdKey("timestamp", typ.purpose)
			payloadType := "application/vnd.secruna." + typ.kind + ".v1+json"
			for _, tc := range []struct {
				name string
				key  keyJSON
				at   string
				want error
			}{
				{"expired at artefact time", withTimes(key, "2026-06-30T23:59:59.999Z", ""), artefactAt, ErrKeyNotValid},
				{"revoked at artefact time", withTimes(key, "", revokedAt), artefactAt, ErrKeyRevoked},
				{"before not_before", key, "2025-12-31T23:59:59.999Z", ErrKeyNotValid},
				{"at not_before", key, key.NotBefore, nil},
				{"at not_after", key, key.NotAfter, nil},
				{"after not_after", key, "2028-01-01T00:00:00.000Z", ErrKeyNotValid},
				{"at revoked_at", withTimes(key, "", revokedAt), revokedAt, ErrKeyRevoked},
				{"before revoked_at", withTimes(key, "", revokedAt), "2026-05-31T23:59:59.999Z", nil},
			} {
				t.Run(tc.name, func(t *testing.T) {
					body := timestamped(t, typ.kind, typ.member, tc.at)
					env := multiSigned(t, payloadType, body, signer{name: "timestamp"})
					payload, kid, err := Accept(env, loadSet(t, tc.key))
					if tc.want != nil {
						if !errors.Is(err, tc.want) || payload != nil || kid != "" {
							t.Fatalf("payload %d bytes, key %q, error %v; want no payload and %v", len(payload), kid, err, tc.want)
						}
					} else if err != nil || !bytes.Equal(payload, body) || kid != key.Kid {
						t.Fatalf("payload %d bytes, key %q, error %v; want signed payload", len(payload), kid, err)
					}
				})
			}
			// Other valid timestamp fields must never substitute for this type's field.
			doc := map[string]string{
				"schema":     "secruna." + typ.kind + "/v1",
				"created_at": artefactAt, "issued_at": artefactAt, "published_at": artefactAt,
				"generated_at": artefactAt, "completed_at": artefactAt,
			}
			doc[typ.member] = "invalid"
			body, err := canon.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			env := multiSigned(t, payloadType, body, signer{name: "timestamp"})
			payload, kid, err := Accept(env, loadSet(t, key))
			if !errors.Is(err, ErrNoTimestamp) || payload != nil || kid != "" {
				t.Fatalf("invalid required timestamp: payload %d bytes, key %q, error %v", len(payload), kid, err)
			}
		})
	}
}

// TestAcceptRequiresTheSchemaOfThePayloadType: the signed payload names the schema of its payload type
// (conventions §5.1); a payload of another or no schema is rejected even when its signature and timestamp verify.
func TestAcceptRequiresTheSchemaOfThePayloadType(t *testing.T) {
	t.Parallel()
	ks := loadSet(t, orgEdKey("bundle-1", "bundle"))
	for _, tc := range []struct{ name, body string }{
		{"membership schema under the bundle type", `{"created_at":"` + artefactAt + `","schema":"secruna.membership/v1"}`},
		{"feed schema under the bundle type", `{"created_at":"` + artefactAt + `","schema":"secruna.feed/v1"}`},
		{"no schema", `{"created_at":"` + artefactAt + `"}`},
		{"schema not a string", `{"created_at":"` + artefactAt + `","schema":1}`},
		{"schema null", `{"created_at":"` + artefactAt + `","schema":null}`},
		{"schema name in another case", `{"Schema":"secruna.bundle/v1","created_at":"` + artefactAt + `"}`},
		{"other schema, then a name that folds to schema", `{"created_at":"` + artefactAt + `","schema":"secruna.membership/v1","ſchema":"secruna.bundle/v1"}`},
	} {
		env := multiSigned(t, bundleType, []byte(tc.body), signer{name: "bundle-1"})
		payload, kid, err := Accept(env, ks)
		if !errors.Is(err, ErrPayloadType) || payload != nil || kid != "" || Rejection(err) != "schema_invalid" {
			t.Errorf("%s: payload %d bytes, key %q, error %v; want no payload and ErrPayloadType", tc.name, len(payload), kid, err)
		}
	}
}

func TestAcceptRejectsInvalidTimestamp(t *testing.T) {
	t.Parallel()
	ks := loadSet(t, orgEdKey("bundle-1", "bundle"))
	for _, tc := range []struct{ name, body string }{
		{"absent", `{}`},
		{"null", `{"created_at":null}`},
		{"number", `{"created_at":123}`},
		{"unparsable", `{"created_at":"invalid"}`},
		{"wrong case", `{"Created_at":"` + artefactAt + `"}`},
		{"nested", `{"nested":{"created_at":"` + artefactAt + `"}}`},
		{"duplicate", `{"created_at":"` + artefactAt + `","created_at":"` + issuedAt + `"}`},
		{"noncanonical", `{"created_at": "` + artefactAt + `"}`},
		{"duplicate schema", `{"created_at":"` + artefactAt + `","schema":"secruna.bundle/v1","schema":"secruna.bundle/v1"}`},
		{"members out of canonical order", `{"schema":"secruna.bundle/v1","created_at":"` + artefactAt + `"}`},
		{"not JSON", `invalid`},
		{"depth bomb", strings.Repeat("[", 513) + "0" + strings.Repeat("]", 513)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := multiSigned(t, bundleType, []byte(tc.body), signer{name: "bundle-1"})
			payload, kid, err := Accept(env, ks)
			if !errors.Is(err, ErrNoTimestamp) || payload != nil || kid != "" || Rejection(err) != "schema_invalid" {
				t.Fatalf("payload %d bytes, key %q, error %v; want no payload and ErrNoTimestamp", len(payload), kid, err)
			}
		})
	}
	// Moving the timestamp into a key's validity interval invalidates the signature.
	env := multiSigned(t, bundleType, artefact(t), signer{name: "bundle-1"})
	env.payload = timestamped(t, "bundle", "created_at", issuedAt)
	payload, kid, err := Accept(env, ks)
	if !errors.Is(err, ErrSignatureMismatch) || payload != nil || kid != "" {
		t.Fatalf("altered timestamp: payload %d bytes, key %q, error %v", len(payload), kid, err)
	}
}

// The payload is read only after a signature over it verifies under a key of the purpose. An
// envelope whose signatures verify under no such key is rejected for its signatures whatever the payload holds,
// and a large payload is not canonicalised for an unauthenticated envelope (ErrNoTimestamp never comes back).
func TestPayloadIsReadOnlyAfterASignatureVerifies(t *testing.T) {
	t.Parallel()
	fk := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()))
	other := testKey("secruna-other-TEST-ONLY-key-do-not-trust")
	bomb := []byte(strings.Repeat("[", 4<<20)) // 4 MiB of nesting: no JSON document
	for _, test := range []struct {
		name string
		env  envJSON
		want error
	}{
		{"unknown key, payload not JSON", signed(other, "test-other", FeedPayloadType, []byte("feed")), ErrUnknownKey},
		{"feed key id, other signer", signed(other, feedKeyID, FeedPayloadType, []byte("feed")), ErrSignatureMismatch},
		{"feed key id, other signer, nesting bomb", signed(other, feedKeyID, FeedPayloadType, bomb), ErrSignatureMismatch},
		{"root key, payload not JSON", signed(rootKey(), rootKeyID, FeedPayloadType, []byte("feed")), ErrSignedByRoot},
	} {
		_, _, err := openFeed(fk, []byte(test.env.text(t)))
		if !errors.Is(err, test.want) || errors.Is(err, ErrNoTimestamp) {
			t.Errorf("%s: %v; want %v and not %v", test.name, err, test.want, ErrNoTimestamp)
		}
	}
	keys, err := certifyKeys(mustRoot(t), []byte(signed(other, rootKeyID, KeySetPayloadType, bomb).text(t)))
	if keys != nil || !errors.Is(err, ErrNotCertified) || !errors.Is(err, ErrSignatureMismatch) || errors.Is(err, ErrNoTimestamp) {
		t.Errorf("a key set signed by another key under the root key id: keys %v, %v; want %v", keys != nil, err, ErrSignatureMismatch)
	}
}

// A FeedKeys that CertifyFeedKeys did not return (the zero value) accepts no feed.
func TestZeroFeedKeysAcceptNothing(t *testing.T) {
	t.Parallel()
	env, err := ParseEnvelope(feedAt(t, feedKey(), feedKeyID, publishedAt))
	if err != nil {
		t.Fatal(err)
	}
	for name, fk := range map[string]*FeedKeys{"zero value": {}, "new": new(FeedKeys), "nil": nil} {
		at, keyID, err := fk.Check(env)
		payload, _, verr := fk.Verify(env)
		if !errors.Is(err, ErrNotCertified) || !errors.Is(verr, ErrNotCertified) || !at.IsZero() || keyID != "" || payload != nil {
			t.Errorf("%s: %v, %q, %v, %v; want %v", name, at, keyID, err, verr, ErrNotCertified)
		}
	}
}

// TestReleaseDigestsPayloadType: a release digest list has its own payload type, signed by a certified feed key at
// published_at. Only VerifyReleaseDigests accepts it, and it accepts nothing else, so a feed reader never receives a
// digest list and a digest-list reader never receives a feed.
func TestReleaseDigestsPayloadType(t *testing.T) {
	t.Parallel()
	fk := mustFeedKeys(t, edKey(feedKeyID, "feed", feedKey()))
	digests := func(key ed25519.PrivateKey, keyID, published string) *Envelope {
		t.Helper()
		doc := map[string]any{"schema": "secruna.release-digests/v1"}
		if published != "" {
			doc["published_at"] = published
		}
		payload, err := canon.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		env, err := ParseEnvelope([]byte(signed(key, keyID, ReleaseDigestsPayloadType, payload).text(t)))
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	good := digests(feedKey(), feedKeyID, publishedAt)
	if payload, id, err := fk.VerifyReleaseDigests(good); err != nil || len(payload) == 0 || id != feedKeyID {
		t.Fatalf("VerifyReleaseDigests(signed list) = %q, %q, %v", payload, id, err)
	}
	if payload, id, err := fk.Verify(good); !errors.Is(err, ErrPayloadType) || payload != nil || id != "" {
		t.Fatalf("feed Verify accepted a digest list: %v", err)
	}
	feed, err := ParseEnvelope(feedAt(t, feedKey(), feedKeyID, publishedAt))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		keys *FeedKeys
		env  *Envelope
		want error
	}{
		{"a feed", fk, feed, ErrPayloadType},
		{"missing published_at", fk, digests(feedKey(), feedKeyID, ""), ErrNoTimestamp},
		{"outside key validity", fk, digests(feedKey(), feedKeyID, "2028-01-01T00:00:00.000Z"), ErrKeyNotValid},
		{"root signer", fk, digests(rootKey(), rootKeyID, publishedAt), ErrSignedByRoot},
		{"no certified keys", nil, good, ErrNotCertified},
		{"zero keys", &FeedKeys{}, good, ErrNotCertified},
	} {
		if payload, id, err := tc.keys.VerifyReleaseDigests(tc.env); !errors.Is(err, tc.want) || payload != nil || id != "" {
			t.Errorf("%s: VerifyReleaseDigests = %q, %q, %v; want %v", tc.name, payload, id, err, tc.want)
		}
	}
	// The release workflow signs the list with Seal under the feed key.
	signer, err := NewEd25519Signer(feedKeyID, feedKey())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(t.Context(), signer, ReleaseDigestsPayloadType, []byte(`{"schema":"secruna.release-digests/v1","published_at":"`+publishedAt+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnvelope(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, id, err := fk.VerifyReleaseDigests(env); err != nil || id != feedKeyID {
		t.Fatalf("a sealed digest list: %q, %v", id, err)
	}
}
