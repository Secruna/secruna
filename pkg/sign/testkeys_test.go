// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

// ADR 0012 consequences, SEC-7: the test keys of the examples are derived from
// public seeds and marked in this package. A release build, which is a build without the tag testkeys (the build
// flag of pkg/sign/keysets), refuses a key set that lists a marked key and names the key. Run both builds:
// tools/go test ./pkg/sign -run TestReleaseBuild and tools/go test -tags testkeys ./pkg/sign -run TestReleaseBuild.

// TestTestKeyMarksAreThePublicSeeds: every mark is the public key of its public seed, and the marks cover the keys
// of both example key sets. TestReleaseMarksCoverPublicFixtures checks the full fixture inventory.
func TestTestKeyMarksAreThePublicSeeds(t *testing.T) {
	t.Parallel()
	marked := map[string]bool{}
	for _, m := range testKeyMarks() {
		var pub []byte
		if len(m.public) == ed25519.PublicKeySize {
			pub, _ = testKey(m.seed).Public().(ed25519.PublicKey)
		} else {
			seed := sha256.Sum256([]byte(m.seed))
			priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
			if err != nil {
				t.Fatal(err)
			}
			pub, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(pub, m.public) {
			t.Errorf("mark %q: public key %s, want %s", m.seed, b64(m.public), b64(pub))
		}
		marked[b64(m.public)] = true
	}
	for _, file := range []string{bundleExampleKeySet, auditExampleKeySet} {
		ks, err := LoadKeySet(readFile(t, file))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, k := range ks.keys {
			if !marked[b64(k.public)] {
				t.Errorf("%s: key %q is not marked as a test key", file, k.id)
			}
		}
	}
}

// TestReleaseBuildRefusesTestKeys: refuseTestKeys in release mode names every marked key of a key set; the build
// decides the mode of CheckRelease, Accept and VerifyRotation.
func TestReleaseBuildRefusesTestKeys(t *testing.T) {
	t.Parallel()
	release := !keysets.TestKeys
	t.Logf("this build is a release build: %v", release)
	for _, tc := range []struct{ file, kid string }{
		{bundleExampleKeySet, bundleExampleKeyID},
		{auditExampleKeySet, auditExampleKeyID},
	} {
		ks, err := LoadKeySet(readFile(t, tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		err = refuseTestKeys(ks, true)
		if !errors.Is(err, ErrTestKey) || !strings.Contains(err.Error(), `"`+tc.kid+`"`) {
			t.Errorf("%s in release mode: %v, want ErrTestKey naming %q", tc.file, err, tc.kid)
		}
		t.Logf("%s in release mode: %v", tc.file, err)
		if err := refuseTestKeys(ks, false); err != nil {
			t.Errorf("%s in test-key mode: %v, want accepted", tc.file, err)
		}
		if err := CheckRelease(ks); errors.Is(err, ErrTestKey) != release {
			t.Errorf("%s: CheckRelease = %v in a build with release %v", tc.file, err, release)
		}
	}

	both := loadSet(t, orgEdKey("bundle-1", "bundle"),
		edKey(bundleExampleKeyID, "bundle", bundleKey()),
		edKey(auditExampleKeyID, "audit", testKey("secruna-audit-TEST-ONLY-key-do-not-trust")))
	if err := refuseTestKeys(both, true); !errors.Is(err, ErrTestKey) ||
		!strings.HasSuffix(err.Error(), `"`+bundleExampleKeyID+`", "`+auditExampleKeyID+`"`) || strings.Contains(err.Error(), "test-bundle-1") {
		t.Errorf("two test keys and one other key in release mode: %v, want both test keys named in order and no other", err)
	}
	if err := refuseTestKeys(loadSet(t, orgEdKey("bundle-1", "bundle")), true); err != nil {
		t.Errorf("a key set without a marked key in release mode: %v", err)
	}
	if err := refuseTestKeys(nil, true); !errors.Is(err, ErrKeySet) {
		t.Errorf("no key set: %v, want ErrKeySet", err)
	}

	// The example bundle envelope, signed by the example test key.
	bundleSet, err := LoadKeySet(readFile(t, bundleExampleKeySet))
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnvelope(readFile(t, "../../docs/examples/bundle/bundle.dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	payload, kid, err := Accept(env, bundleSet)
	switch {
	case release && (!errors.Is(err, ErrTestKey) || payload != nil || !strings.Contains(err.Error(), bundleExampleKeyID)):
		t.Errorf("release build, example bundle: %v, want ErrTestKey naming %q", err, bundleExampleKeyID)
	case !release && (err != nil || kid != bundleExampleKeyID):
		t.Errorf("test-key build, example bundle: key %q, error %v; want accepted", kid, err)
	}
	t.Logf("example bundle under the example key set: key %q, error %v", kid, err)

	// A rotation into a key set that lists a test key.
	key1 := orgEdKey("bundle-1", "bundle")
	next, err := VerifyRotation(loadSet(t, key1),
		rotation(t, artefactAt, []keyJSON{key1, edKey(bundleExampleKeyID, "bundle", bundleKey())}, signer{name: "bundle-1"}))
	if release != errors.Is(err, ErrTestKey) || release != (next == nil) {
		t.Errorf("rotation to a test key with release %v: key set %v, error %v", release, next, err)
	}
	t.Logf("rotation to a test key: error %v", err)
}

// TestReleaseMarksCoverPublicFixtures: every key of the key sets that the repository publishes (the examples, the
// conformance vectors, the test fixtures and the test feed-root key set) is marked, matched by its public key
// whatever its key id; the key set that a release build embeds lists no marked key.
// One known exception: the licence test key (testKeyMarks says why), which this test lets pass by its public key.
func TestReleaseMarksCoverPublicFixtures(t *testing.T) {
	t.Parallel()
	licencePub, _ := testKey("secruna-licence-TEST-ONLY-key-do-not-trust").Public().(ed25519.PublicKey)
	unmarkedLicenceKey := b64(licencePub)
	files := []string{
		bundleExampleKeySet, auditExampleKeySet,
		"../../docs/examples/scan/test-keyset.json",
		"../../docs/examples/evidence/pack-example/manifest.json",
		"../../docs/examples/guard/device.json",
		"../../testdata/conformance/sign/keyset.json",
		"../../testdata/fixtures/audit-export/test-keyset.json",
		"../../testdata/fixtures/evidence-pack/test-keyset.json",
		rootFile,
	}
	for _, file := range files {
		data := readFile(t, file)
		var doc struct {
			KeySet json.RawMessage `json:"keyset"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if doc.KeySet != nil {
			data = doc.KeySet
		}
		ks, err := ParseKeySet(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, k := range ks.keys {
			if b64(k.public) == unmarkedLicenceKey {
				continue
			}
			k.id = "renamed-public-fixture"
			err := refuseTestKeys(&KeySet{keys: []key{k}}, true)
			if !errors.Is(err, ErrTestKey) || !strings.Contains(err.Error(), `"renamed-public-fixture"`) {
				t.Errorf("%s (%s, %s): error %v, want ErrTestKey naming the key", file, k.alg, b64(k.public), err)
			}
			if err := refuseTestKeys(&KeySet{keys: []key{k}}, false); err != nil {
				t.Errorf("%s: in test-key mode: %v", file, err)
			}
		}
	}
	release, err := ParseKeySet(readFile(t, "keysets/feed-root.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseTestKeys(release, true); err != nil {
		t.Errorf("the release feed-root key set: %v, want no marked key", err)
	}
}
