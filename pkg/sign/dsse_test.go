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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
)

// DSSE envelope parsing and Ed25519 verification (conventions §5.1, ADR 0012; FR-1.14, SEC-18).
// Every key in this file is derived from a public label, as docs/examples/scan/gen_examples.py derives
// the key of the feed example. They are test keys: nothing here is a secret and nothing here reaches a build.

const (
	exampleDir   = "../../docs/examples/scan/"
	vectorFile   = "../../testdata/conformance/sign/envelopes.jsonl"
	vectorKeySet = "../../testdata/conformance/sign/keyset.json"

	feedType    = "application/vnd.secruna.feed.v1+json"
	licenceType = "application/vnd.secruna.licence.v1+json"

	feedKeyID    = "secruna-feed-test"
	revokedKeyID = "test-feed-revoked"
	licenceKeyID = "test-licence"
	p256KeyID    = "test-feed-p256"

	notBefore = "2026-01-01T00:00:00.000Z"
	notAfter  = "2027-12-31T23:59:59.999Z"
	revokedAt = "2026-06-01T00:00:00.000Z"
	signedAt  = "2026-11-22T12:00:00.000Z"

	alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// TestMain adds the flag -update, which rewrites testdata/conformance/sign from the generator below:
// tools/go test ./pkg/sign -run TestVerifyConformanceVectors -update.
func TestMain(m *testing.M) {
	flag.Bool("update", false, "rewrite testdata/conformance/sign from the generator in dsse_test.go")
	os.Exit(m.Run())
}

func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func feedKey() ed25519.PrivateKey { return testKey("secruna-feed-TEST-ONLY-key-do-not-trust") }
func revokedKey() ed25519.PrivateKey {
	return testKey("secruna-feed-revoked-TEST-ONLY-key-do-not-trust")
}

func licenceKey() ed25519.PrivateKey { return testKey("secruna-licence-TEST-ONLY-key-do-not-trust") }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05.000Z", s)
	if err != nil {
		t.Fatalf("time %q: %v", s, err)
	}
	return at
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

// refPAE is the pre-authentication encoding written from the DSSE v1.0 protocol text, independently of pae.
func refPAE(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

type sigJSON struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type envJSON struct {
	PayloadType string    `json:"payloadType"`
	Payload     string    `json:"payload"`
	Signatures  []sigJSON `json:"signatures"`
}

func (e envJSON) text(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return string(raw)
}

func signed(key ed25519.PrivateKey, keyID, payloadType string, payload []byte) envJSON {
	sig := ed25519.Sign(key, refPAE(payloadType, payload))
	return envJSON{PayloadType: payloadType, Payload: b64(payload), Signatures: []sigJSON{{KeyID: keyID, Sig: b64(sig)}}}
}

func flipBit(b []byte, bit int) []byte {
	out := bytes.Clone(b)
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

// open is the only way a caller reaches a payload: parse, then verify.
func open(data []byte, ks *KeySet, purpose Purpose, at time.Time) ([]byte, string, error) {
	env, err := ParseEnvelope(data)
	if err != nil {
		return nil, "", err
	}
	return Verify(env, ks, purpose, at)
}

// codes maps the expectation of a conformance vector to the error that Verify or ParseEnvelope wraps.
func codes() map[string]error {
	return map[string]error{
		"malformed":             ErrMalformed,
		"base64":                ErrBase64,
		"no_signatures":         ErrNoSignatures,
		"unknown_key":           ErrUnknownKey,
		"wrong_purpose":         ErrWrongPurpose,
		"payload_type":          ErrPayloadType,
		"key_not_valid":         ErrKeyNotValid,
		"key_revoked":           ErrKeyRevoked,
		"unsupported_algorithm": ErrUnsupportedAlgorithm,
		"signed_without_pae":    ErrSignedWithoutPAE,
		"malformed_signature":   ErrMalformedSignature,
		"signature_mismatch":    ErrSignatureMismatch,
	}
}

// vector is one line of testdata/conformance/sign/envelopes.jsonl. The envelope is carried as text, so that
// malformed JSON and non-canonical base64 survive the file format.
type vector struct {
	ID            string `json:"id"`
	Note          string `json:"note"`
	Envelope      string `json:"envelope"`
	Purpose       string `json:"purpose"`
	At            string `json:"at"`
	Expect        string `json:"expect"`
	KeyID         string `json:"key_id,omitempty"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

// checkVector runs one vector. A rejected envelope must wrap exactly the expected error of codes and no other,
// and must return no payload and no key id.
func checkVector(t *testing.T, ks *KeySet, v vector) error {
	t.Helper()
	payload, keyID, err := open([]byte(v.Envelope), ks, Purpose(v.Purpose), mustTime(t, v.At))
	if v.Expect == "ok" {
		if err != nil {
			t.Fatalf("%s: rejected: %v", v.ID, err)
		}
		sum := sha256.Sum256(payload)
		if got := hex.EncodeToString(sum[:]); got != v.PayloadSHA256 || keyID != v.KeyID {
			t.Errorf("%s: payload sha256 %s under key %q, want %s under key %q", v.ID, got, keyID, v.PayloadSHA256, v.KeyID)
		}
		return nil
	}
	if _, known := codes()[v.Expect]; !known {
		t.Fatalf("%s: unknown expectation %q", v.ID, v.Expect)
	}
	if err == nil {
		t.Fatalf("%s: accepted, want %s", v.ID, v.Expect)
	}
	if payload != nil || keyID != "" {
		t.Errorf("%s: a rejected envelope returned a payload or a key id", v.ID)
	}
	all := codes()
	for _, code := range slices.Sorted(maps.Keys(all)) {
		if got, want := errors.Is(err, all[code]), code == v.Expect; got != want {
			t.Errorf("%s: error %q: is %s = %t, want %t", v.ID, err, code, got, want)
		}
	}
	return err
}

func replaceOnce(t *testing.T, s, old, replacement string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("generator: %q occurs %d times, want once", old, strings.Count(s, old))
	}
	return strings.Replace(s, old, replacement, 1)
}

// buildVectors is the generator of envelopes.jsonl. Signatures are made with the standard library and refPAE.
func buildVectors(t *testing.T) []vector {
	t.Helper()
	payload := []byte(`{"feed_version":1,"schema":"secruna.feed/v1"}`)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	good := signed(feedKey(), feedKeyID, feedType, payload)
	goodText := good.text(t)
	sig := good.Signatures[0].Sig
	rawSig, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		t.Fatalf("generator: %v", err)
	}

	var out []vector
	accept := func(id, note, envelope, purpose, at, keyID string) {
		out = append(out, vector{ID: id, Note: note, Envelope: envelope, Purpose: purpose, At: at, Expect: "ok", KeyID: keyID, PayloadSHA256: digest})
	}
	reject := func(id, note, envelope, purpose, at, expect string) {
		out = append(out, vector{ID: id, Note: note, Envelope: envelope, Purpose: purpose, At: at, Expect: expect})
	}
	with := func(change func(*envJSON)) string {
		e := good
		e.Signatures = slices.Clone(good.Signatures)
		change(&e)
		return e.text(t)
	}
	withSig := func(s string) string { return with(func(e *envJSON) { e.Signatures[0].Sig = s }) }

	accept("valid", "one Ed25519 signature over PAE by a feed key valid at the time", goodText, "feed", signedAt, feedKeyID)
	accept("valid-second-signature", "rotation overlap: the first signature names an unknown key, the second verifies",
		with(func(e *envJSON) {
			e.Signatures = append([]sigJSON{{KeyID: "secruna-feed-next", Sig: sig}}, e.Signatures...)
		}), "feed", signedAt, feedKeyID)
	accept("valid-at-not-before", "the validity interval includes not_before", goodText, "feed", notBefore, feedKeyID)
	accept("valid-at-not-after", "the validity interval includes not_after", goodText, "feed", notAfter, feedKeyID)
	accept("valid-before-revocation", "a key revoked later is accepted one millisecond before revoked_at",
		signed(revokedKey(), revokedKeyID, feedType, payload).text(t), "feed", "2026-05-31T23:59:59.999Z", revokedKeyID)
	accept("valid-licence", "a key of purpose licence under the purpose licence",
		signed(licenceKey(), licenceKeyID, licenceType, payload).text(t), "licence", signedAt, licenceKeyID)

	reject("payload-bit-flipped", "one bit of the payload changed after signing",
		with(func(e *envJSON) { e.Payload = b64(flipBit(payload, 0)) }), "feed", signedAt, "signature_mismatch")
	reject("signature-bit-flipped", "the top bit of the signature changed, so its scalar S is not below the group order",
		withSig(b64(flipBit(rawSig, 511))), "feed", signedAt, "malformed_signature")
	reject("signature-low-bit-flipped", "one bit of the signature point R changed",
		withSig(b64(flipBit(rawSig, 0))), "feed", signedAt, "signature_mismatch")
	reject("payload-type-changed", "the payload type is not the signed one",
		with(func(e *envJSON) { e.PayloadType = "application/vnd.secruna.bundle.v1+json" }), "feed", signedAt, "payload_type")
	reject("signature-by-another-key", "signed by the licence key under the key id of the feed key",
		signed(licenceKey(), feedKeyID, feedType, payload).text(t), "feed", signedAt, "signature_mismatch")
	reject("signature-too-short", "a signature of 63 bytes", withSig(b64(rawSig[:63])), "feed", signedAt, "malformed_signature")
	reject("unknown-keyid", "the key id is not in the key set",
		with(func(e *envJSON) { e.Signatures[0].KeyID = "secruna-feed-other" }), "feed", signedAt, "unknown_key")
	reject("no-signatures", "an empty signatures list", with(func(e *envJSON) { e.Signatures = []sigJSON{} }), "feed", signedAt, "no_signatures")
	reject("signed-without-pae", "the signature covers the payload bytes instead of PAE(payloadType, payload)",
		withSig(b64(ed25519.Sign(feedKey(), payload))), "feed", signedAt, "signed_without_pae")

	spare := strings.IndexByte(alphabet, sig[85])
	reject("base64-trailing-bits", "the unused bits of the last signature character are not zero",
		withSig(sig[:85]+alphabet[spare+1:spare+2]+"=="), "feed", signedAt, "base64")
	reject("base64-unpadded", "the signature has no padding", withSig(strings.TrimRight(sig, "=")), "feed", signedAt, "base64")
	// The first feed version whose signature has a character that the URL-safe alphabet writes differently.
	urlSafe := good
	for n := 2; !strings.ContainsAny(urlSafe.Signatures[0].Sig, "+/"); n++ {
		urlSafe = signed(feedKey(), feedKeyID, feedType, fmt.Appendf(nil, `{"feed_version":%d,"schema":"secruna.feed/v1"}`, n))
	}
	urlSafe.Signatures = []sigJSON{{KeyID: feedKeyID, Sig: strings.NewReplacer("+", "-", "/", "_").Replace(urlSafe.Signatures[0].Sig)}}
	reject("base64-url-alphabet", "the signature uses the URL-safe alphabet", urlSafe.text(t), "feed", signedAt, "base64")
	reject("base64-line-break", "the payload has a line break inside the base64 text",
		with(func(e *envJSON) { e.Payload = e.Payload[:4] + "\n" + e.Payload[4:] }), "feed", signedAt, "base64")

	reject("wrong-purpose", "a feed key under the purpose licence", goodText, "licence", signedAt, "wrong_purpose")
	reject("key-not-yet-valid", "one millisecond before not_before", goodText, "feed", "2025-12-31T23:59:59.999Z", "key_not_valid")
	reject("key-expired", "one millisecond after not_after", goodText, "feed", "2028-01-01T00:00:00.000Z", "key_not_valid")
	reject("key-revoked", "at revoked_at the key is revoked",
		signed(revokedKey(), revokedKeyID, feedType, payload).text(t), "feed", revokedAt, "key_revoked")
	reject("invalid-ecdsa-signature", "the key is ecdsa-p256-sha256; the signature is an invalid placeholder",
		with(func(e *envJSON) { e.Signatures[0] = sigJSON{KeyID: p256KeyID, Sig: b64(make([]byte, 64))} }), "feed", signedAt, "signature_mismatch")

	reject("not-json", "the envelope is not JSON", "not json", "feed", signedAt, "malformed")
	reject("trailing-data", "a second JSON value follows the envelope", goodText+"{}", "feed", signedAt, "malformed")
	reject("unknown-member", "a member that DSSE v1.0 does not define",
		replaceOnce(t, goodText, `{"payloadType"`, `{"extra":"x","payloadType"`), "feed", signedAt, "malformed")
	reject("duplicate-member", "the member payload occurs twice",
		replaceOnce(t, goodText, `,"signatures"`, `,"payload":"`+good.Payload+`","signatures"`), "feed", signedAt, "malformed")
	reject("member-name-case", "member names are case-sensitive", replaceOnce(t, goodText, `"payloadType"`, `"PayloadType"`), "feed", signedAt, "malformed")
	reject("payload-null", "the payload is null", replaceOnce(t, goodText, `"`+good.Payload+`"`, "null"), "feed", signedAt, "malformed")
	reject("payload-type-missing", "no payloadType member",
		replaceOnce(t, goodText, `"payloadType":"`+feedType+`",`, ""), "feed", signedAt, "malformed")
	reject("signature-without-sig", "a signature object without sig", replaceOnce(t, goodText, `,"sig":"`+sig+`"`, ""), "feed", signedAt, "malformed")
	reject("signatures-not-an-array", "signatures is an object", replaceOnce(t, goodText, `[{"keyid"`, `{"x":[{"keyid"`)+"}", "feed", signedAt, "malformed")
	reject("too-many-signatures", "17 signatures",
		with(func(e *envJSON) { e.Signatures = slices.Repeat(e.Signatures, 17) }), "feed", signedAt, "malformed")
	return out
}

type keyJSON struct {
	Alg       string `json:"alg"`
	Kid       string `json:"kid"`
	NotAfter  string `json:"not_after"`
	NotBefore string `json:"not_before"`
	PublicKey string `json:"public_key"`
	Purpose   string `json:"purpose"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

type keySetJSON struct {
	Keys   []keyJSON `json:"keys"`
	Note   string    `json:"note,omitempty"`
	Schema string    `json:"schema"`
}

func edKey(kid, purpose string, key ed25519.PrivateKey) keyJSON {
	pub, _ := key.Public().(ed25519.PublicKey)
	return keyJSON{Alg: "ed25519", Kid: kid, NotAfter: notAfter, NotBefore: notBefore, PublicKey: b64(pub), Purpose: purpose}
}

// buildKeySet is the generator of testdata/conformance/sign/keyset.json. Its first key is the key of the feed
// example in docs/examples/scan.
func buildKeySet(t *testing.T) keySetJSON {
	t.Helper()
	seed := sha256.Sum256([]byte("secruna-feed-p256-TEST-ONLY-key-do-not-trust"))
	p256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		t.Fatalf("generator: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	if err != nil {
		t.Fatalf("generator: %v", err)
	}
	revoked := edKey(revokedKeyID, "feed", revokedKey())
	revoked.RevokedAt = revokedAt
	return keySetJSON{
		Schema: "secruna.keyset/v1",
		Note:   "TEST keys derived from public seeds for conformance vectors only; never embedded in a release.",
		Keys: []keyJSON{
			edKey(feedKeyID, "feed", feedKey()),
			revoked,
			edKey(licenceKeyID, "licence", licenceKey()),
			{Alg: "ecdsa-p256-sha256", Kid: p256KeyID, NotAfter: notAfter, NotBefore: notBefore, PublicKey: b64(spki), Purpose: "feed"},
		},
	}
}

func (k keySetJSON) text(t *testing.T) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		t.Fatalf("marshal key set: %v", err)
	}
	return append(raw, '\n')
}

func testKeySet(t *testing.T) *KeySet {
	t.Helper()
	ks, err := ParseKeySet(buildKeySet(t).text(t))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	return ks
}

// TestVerifyExampleFeed is acceptance criterion 1: the feed example of the design verifies under the test key set,
// and the payload is the RFC 8785 form of feed.json (conventions §5.1).
func TestVerifyExampleFeed(t *testing.T) {
	t.Parallel()
	ks, err := ParseKeySet(readFile(t, exampleDir+"test-keyset.json"))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	env, err := ParseEnvelope(readFile(t, exampleDir+"feed.dsse.json"))
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if env.PayloadType() != feedType {
		t.Errorf("payload type %q, want %q", env.PayloadType(), feedType)
	}
	payload, keyID, err := Verify(env, ks, PurposeFeed, mustTime(t, signedAt))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	t.Logf("feed.dsse.json verified at %s with key id %s (%d payload bytes)", signedAt, keyID, len(payload))
	if keyID != feedKeyID {
		t.Errorf("key id %q, want %q", keyID, feedKeyID)
	}
	want, err := canon.Transform(readFile(t, exampleDir+"feed.json"))
	if err != nil {
		t.Fatalf("canonical form of feed.json: %v", err)
	}
	if !bytes.Equal(payload, want) {
		t.Error("the verified payload is not the canonical form of feed.json")
	}
}

// TestVerifyRejects is acceptance criterion 2: seven rejection cases, each with a distinct error. The
// flipped signature bit is the top bit of S, which RFC 8032 rejects before any curve arithmetic
// (ErrMalformedSignature); a flipped bit of R or of the low bits of S ends in ErrSignatureMismatch, as a changed
// payload does (vector signature-low-bit-flipped).
func TestVerifyRejects(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	vectors := map[string]vector{}
	for _, v := range buildVectors(t) {
		vectors[v.ID] = v
	}
	cases := []struct {
		name, id string
		want     error
	}{
		{"a flipped payload bit", "payload-bit-flipped", ErrSignatureMismatch},
		{"a flipped signature bit", "signature-bit-flipped", ErrMalformedSignature},
		{"a changed payloadType", "payload-type-changed", ErrPayloadType},
		{"an unknown keyid", "unknown-keyid", ErrUnknownKey},
		{"an empty signatures list", "no-signatures", ErrNoSignatures},
		{"a signature over the payload without PAE", "signed-without-pae", ErrSignedWithoutPAE},
		{"non-canonical base64", "base64-trailing-bits", ErrBase64},
	}
	// distinct maps the codes that a returned error wraps to the case that returned it.
	distinct := map[string]string{}
	all := codes()
	for _, c := range cases {
		v, found := vectors[c.id]
		if !found {
			t.Fatalf("no vector %q", c.id)
		}
		if !errors.Is(codes()[v.Expect], c.want) {
			t.Errorf("%s: the vector expects %s, the case wants %v", c.name, v.Expect, c.want)
		}
		err := checkVector(t, ks, v)
		t.Logf("%-42s -> %v", c.name, err)
		var wrapped []string
		for _, code := range slices.Sorted(maps.Keys(all)) {
			if errors.Is(err, all[code]) {
				wrapped = append(wrapped, code)
			}
		}
		class := strings.Join(wrapped, "+")
		if other, seen := distinct[class]; seen || class == "" {
			t.Errorf("%s: the error wraps %q, as %q does: the errors are not distinct", c.name, class, other)
		}
		distinct[class] = c.name
	}
}

// TestMalformedSignatureBound: a signature is malformed when it is not 64 bytes or its scalar S is at or above the
// group order L (RFC 8032 §5.1.7); S = L-1 is well formed and fails as a mismatch. The outcome is a rejection in
// every case.
func TestMalformedSignatureBound(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	at := mustTime(t, signedAt)
	good := signed(feedKey(), feedKeyID, feedType, []byte(`{"schema":"secruna.feed/v1"}`))
	rawSig, err := base64.StdEncoding.DecodeString(good.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
	order, err := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	if err != nil {
		t.Fatal(err)
	}
	withS := func(s []byte) []byte { return append(bytes.Clone(rawSig[:32]), s...) }
	belowOrder := bytes.Clone(order)
	belowOrder[0]--
	cases := []struct {
		name string
		sig  []byte
		want error
	}{
		{"S = L", withS(order), ErrMalformedSignature},
		{"S = L-1", withS(belowOrder), ErrSignatureMismatch},
		{"S = 2^256-1", withS(bytes.Repeat([]byte{0xff}, 32)), ErrMalformedSignature},
		{"65 bytes", append(bytes.Clone(rawSig), 0), ErrMalformedSignature},
		{"empty", []byte{}, ErrMalformedSignature},
	}
	for _, c := range cases {
		e := good
		e.Signatures = []sigJSON{{KeyID: feedKeyID, Sig: b64(c.sig)}}
		payload, keyID, err := open([]byte(e.text(t)), ks, PurposeFeed, at)
		if payload != nil || keyID != "" || !errors.Is(err, c.want) {
			t.Errorf("%s: payload %t, key id %q, error %v, want %v", c.name, payload != nil, keyID, err, c.want)
		}
		for _, other := range []error{ErrMalformedSignature, ErrSignatureMismatch} {
			if !errors.Is(c.want, other) && errors.Is(err, other) {
				t.Errorf("%s: error %v also wraps %v", c.name, err, other)
			}
		}
	}
}

// TestVerifySingleBitChanges is the security property of verification: any single-bit change to the payload, the
// payload type or the signature makes verification fail, and so does any single-bit change to the envelope text.
func TestVerifySingleBitChanges(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	at := mustTime(t, signedAt)
	payload := []byte(`{"feed_version":1,"schema":"secruna.feed/v1"}`)
	good := signed(feedKey(), feedKeyID, feedType, payload)
	sig, err := base64.StdEncoding.DecodeString(good.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := open([]byte(good.text(t)), ks, PurposeFeed, at); err != nil {
		t.Fatalf("the unchanged envelope is rejected: %v", err)
	}
	mustFail := func(what string, bit int, envelope string) {
		t.Helper()
		if got, keyID, err := open([]byte(envelope), ks, PurposeFeed, at); err == nil || got != nil || keyID != "" {
			t.Errorf("%s bit %d: Verify returned a payload (%t), key id %q, error %v", what, bit, got != nil, keyID, err)
		}
	}
	for bit := range len(payload) * 8 {
		e := good
		e.Payload = b64(flipBit(payload, bit))
		mustFail("payload", bit, e.text(t))
	}
	for bit := range len(feedType) * 8 {
		e := good
		e.PayloadType = string(flipBit([]byte(feedType), bit))
		mustFail("payload type", bit, e.text(t))
	}
	for bit := range len(sig) * 8 {
		e := good
		e.Signatures = []sigJSON{{KeyID: feedKeyID, Sig: b64(flipBit(sig, bit))}}
		mustFail("signature", bit, e.text(t))
	}
	text := []byte(good.text(t))
	for bit := range len(text) * 8 {
		mustFail("envelope text", bit, string(flipBit(text, bit)))
	}
}

// TestVerifyConformanceVectors runs testdata/conformance/sign/envelopes.jsonl against keyset.json, and fails when
// either file differs from the generator of this file.
func TestVerifyConformanceVectors(t *testing.T) {
	t.Parallel()
	var want bytes.Buffer
	for _, v := range buildVectors(t) {
		line, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		want.Write(append(line, '\n'))
	}
	wantKeys := buildKeySet(t).text(t)
	if flag.Lookup("update").Value.String() == "true" {
		for path, content := range map[string][]byte{vectorFile: want.Bytes(), vectorKeySet: wantKeys} {
			if err := os.WriteFile(path, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	keys := readFile(t, vectorKeySet)
	file := readFile(t, vectorFile)
	if !bytes.Equal(keys, wantKeys) || !bytes.Equal(file, want.Bytes()) {
		t.Error("testdata/conformance/sign differs from the generator; see TestMain for -update")
	}
	ks, err := ParseKeySet(keys)
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(file), "\n"), "\n")
	if len(lines) < 30 {
		t.Fatalf("%d vectors, want at least 30", len(lines))
	}
	seen := map[string]bool{}
	for _, line := range lines {
		var v vector
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("vector line: %v", err)
		}
		if seen[v.ID] {
			t.Errorf("vector id %q occurs twice", v.ID)
		}
		seen[v.ID] = true
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			_ = checkVector(t, ks, v)
		})
	}
}

// TestVerifyFailsClosed: absent input, a zero time and several failing signatures never yield a payload.
func TestVerifyFailsClosed(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	at := mustTime(t, signedAt)
	payload := []byte(`{"schema":"secruna.feed/v1"}`)
	good := signed(feedKey(), feedKeyID, feedType, payload)
	env, err := ParseEnvelope([]byte(good.text(t)))
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	two := good
	two.Signatures = []sigJSON{{KeyID: "secruna-feed-other", Sig: good.Signatures[0].Sig}, {KeyID: feedKeyID, Sig: b64(make([]byte, 64))}}
	twoEnv, err := ParseEnvelope([]byte(two.text(t)))
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	cases := []struct {
		name string
		env  *Envelope
		ks   *KeySet
		at   time.Time
		want []error
	}{
		{"nil envelope", nil, ks, at, []error{ErrNoSignatures}},
		{"zero envelope", &Envelope{}, ks, at, []error{ErrNoSignatures}},
		{"nil key set", env, nil, at, []error{ErrUnknownKey}},
		{"zero key set", env, &KeySet{}, at, []error{ErrUnknownKey}},
		{"zero time", env, ks, time.Time{}, []error{ErrKeyNotValid}},
		{"two failing signatures", twoEnv, ks, at, []error{ErrUnknownKey, ErrSignatureMismatch}},
	}
	for _, c := range cases {
		got, keyID, err := Verify(c.env, c.ks, PurposeFeed, c.at)
		if got != nil || keyID != "" {
			t.Errorf("%s: returned a payload or a key id", c.name)
		}
		for _, want := range c.want {
			if !errors.Is(err, want) {
				t.Errorf("%s: error %v, want %v", c.name, err, want)
			}
		}
	}
	// The payload that Verify returns is a copy: changing it does not change what the envelope verifies to.
	first, _, err := Verify(env, ks, PurposeFeed, at)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	first[0] ^= 1
	if second, _, err := Verify(env, ks, PurposeFeed, at); err != nil || !bytes.Equal(second, payload) {
		t.Errorf("after the caller changed the first result: payload %q, error %v", second, err)
	}
}

// TestParseLimits: an envelope or a key set over its size limit is refused before it is parsed.
func TestParseLimits(t *testing.T) {
	t.Parallel()
	if _, err := ParseEnvelope(bytes.Repeat([]byte(" "), MaxEnvelopeBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("ParseEnvelope over the limit: %v, want ErrTooLarge", err)
	}
	if _, err := ParseKeySet(bytes.Repeat([]byte(" "), MaxKeySetBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("ParseKeySet over the limit: %v, want ErrTooLarge", err)
	}
}

// TestParseKeySetRejects: a key set that is not exactly a usable secruna.keyset/v1 yields no key set.
func TestParseKeySetRejects(t *testing.T) {
	t.Parallel()
	good := string(buildKeySet(t).text(t))
	if _, err := ParseKeySet([]byte(good)); err != nil {
		t.Fatalf("the unchanged key set is rejected: %v", err)
	}
	feedPub := edKey(feedKeyID, "feed", feedKey()).PublicKey
	p256Pub := ecKey(t, p256KeyID, elliptic.P256()).PublicKey
	p256 := func(public string) string { return replaceOnce(t, good, buildKeySet(t).Keys[3].PublicKey, public) }
	if _, err := ParseKeySet([]byte(p256(p256Pub))); err != nil {
		t.Fatalf("another valid P-256 key is rejected: %v", err)
	}
	p256DER, err := base64.StdEncoding.DecodeString(p256Pub)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := bytes.Clone(p256DER)
	offCurve[len(offCurve)-1] ^= 1
	seventeen := buildKeySet(t)
	for i := range 13 {
		seventeen.Keys = append(seventeen.Keys, edKey(fmt.Sprintf("extra-%d", i), "feed", feedKey()))
	}
	cases := map[string]string{
		"not JSON":                    "not json",
		"trailing data":               good + "{}",
		"another schema":              replaceOnce(t, good, "secruna.keyset/v1", "secruna.keyset/v2"),
		"no keys":                     `{"keys":[],"schema":"secruna.keyset/v1"}`,
		"keys absent":                 `{"schema":"secruna.keyset/v1"}`,
		"17 keys":                     string(seventeen.text(t)),
		"unknown member":              replaceOnce(t, good, `"schema"`, `"extra": 1, "schema"`),
		"duplicate kid":               replaceOnce(t, good, revokedKeyID, feedKeyID),
		"empty kid":                   replaceOnce(t, good, `"`+licenceKeyID+`"`, `""`),
		"unknown algorithm":           replaceOnce(t, good, "ecdsa-p256-sha256", "rsa-pss"),
		"empty purpose":               replaceOnce(t, good, `"licence"`, `""`),
		"public key not base64":       replaceOnce(t, good, feedPub, "!"+feedPub[1:]),
		"public key unpadded":         replaceOnce(t, good, feedPub, strings.TrimRight(feedPub, "=")),
		"ed25519 key of 31 bytes":     replaceOnce(t, good, feedPub, b64(make([]byte, 31))),
		"P-256 key empty":             p256(""),
		"P-256 key of 32 raw bytes":   p256(feedPub),
		"P-256 key as a bare point":   p256(b64(p256DER[len(p256DER)-65:])),
		"P-256 key with a byte after": p256(b64(append(bytes.Clone(p256DER), 0))),
		"P-256 key off the curve":     p256(b64(offCurve)),
		"P-256 key on P-384":          p256(ecKey(t, "test-feed-p384", elliptic.P384()).PublicKey),
		"time without milliseconds":   replaceOnce(t, good, revokedAt, "2026-06-01T00:00:00Z"),
		"time with an offset":         replaceOnce(t, good, revokedAt, "2026-06-01T00:00:00.000+00:00"),
		"not_after before not_before": strings.ReplaceAll(good, notAfter, "2025-01-01T00:00:00.000Z"),
		"not_before absent": replaceOnce(t, good, `"not_before": "`+notBefore+`",
      "public_key": "`+feedPub, `"public_key": "`+feedPub),
		"member name in another case": replaceOnce(t, good, `"purpose": "licence"`, `"Purpose": "licence"`),
		"repeated public_key":         replaceOnce(t, good, `"purpose": "licence"`, `"public_key": "`+feedPub+`", "purpose": "licence"`),
		"repeated schema":             replaceOnce(t, good, `"schema"`, `"schema": "secruna.keyset/v1", "schema"`),
		"revoked_at null":             replaceOnce(t, good, `"revoked_at": "`+revokedAt+`"`, `"revoked_at": null`),
		"unknown purpose":             replaceOnce(t, good, `"licence"`, `"device"`),
	}
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		if ks, err := ParseKeySet([]byte(cases[name])); !errors.Is(err, ErrKeySet) || ks != nil {
			t.Errorf("%s: key set %v, error %v, want ErrKeySet", name, ks, err)
		}
	}
	// The absent not_before is rejected for its own reason, not as an unknown or a misspelt member.
	if _, err := ParseKeySet([]byte(cases["not_before absent"])); err == nil || !strings.Contains(err.Error(), "not_before") {
		t.Errorf("not_before absent: error %v, want one about not_before", err)
	}
}

// TestPAE compares pae with the example of the DSSE v1.0 protocol text and with refPAE.
func TestPAE(t *testing.T) {
	t.Parallel()
	const want = "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got := pae("http://example.com/HelloWorld", []byte("hello world")); string(got) != want {
		t.Errorf("pae = %q, want %q", got, want)
	}
	// Lengths count bytes, not characters.
	if got, want := pae("ä", []byte("€")), refPAE("ä", []byte("€")); !bytes.Equal(got, want) || !bytes.HasPrefix(got, []byte("DSSEv1 2 ä 3 ")) {
		t.Errorf("pae = %q, want %q", got, want)
	}
}

// TestNoUnverifiedPayloadAccess is acceptance criterion 3, read conservatively. It lists every exported function,
// method (of any type, interfaces included), function type and package-level variable of the package with each
// result whose type could carry payload bytes, and the list must equal the reviewed one below. Only error, bool,
// int, time.Time and the opaque types of the package are left out, so a new accessor fails here whatever it
// returns: []byte, string, a named byte type, an io.Reader or a function value. The reviewed entries return the
// payload after Verify only (Verify, Accept, FeedKeys.Verify), sign or encode bytes that the caller owns (PAE,
// Seal, Sign), or return strings that are no payload (key ids, the payload type, a rejection value). No exported
// struct has an exported field, and fmt prints an envelope without its payload.
func TestNoUnverifiedPayloadAccess(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	opaque := map[string]bool{
		"error": true, "bool": true, "int": true, "time.Time": true,
		"*Envelope": true, "*KeySet": true, "*FeedKeys": true, "Signer": true,
	}
	var found, exportedFields []string
	results := func(name string, list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, result := range list.List {
			if typ := types.ExprString(result.Type); !opaque[typ] {
				found = append(found, name+" "+typ)
			}
		}
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, entry.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if !decl.Name.IsExported() {
					continue
				}
				name := decl.Name.Name
				if decl.Recv != nil {
					name = types.ExprString(decl.Recv.List[0].Type) + "." + name
				}
				results(name, decl.Type.Results)
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						exportedFields = append(exportedFields, typeAccess(spec, results)...)
					case *ast.ValueSpec:
						if decl.Tok != token.VAR {
							continue
						}
						for i, name := range spec.Names {
							if name.IsExported() && (i >= len(spec.Values) || !isErrorsNew(spec.Values[i])) {
								found = append(found, "var "+name.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(found)
	want := []string{
		"*Envelope.PayloadType string",
		"*FeedKeys.Check string",
		"*FeedKeys.Verify []byte",
		"*FeedKeys.Verify string",
		"*FeedKeys.VerifyReleaseDigests []byte",
		"*FeedKeys.VerifyReleaseDigests string",
		"*ed25519Signer.Algorithm string",
		"*ed25519Signer.KeyID string",
		"*ed25519Signer.Sign []byte",
		"Accept []byte",
		"Accept string",
		"PAE []byte",
		"Rejection string",
		"Seal []byte",
		"Signer.Algorithm string",
		"Signer.KeyID string",
		"Signer.Sign []byte",
		"Verify []byte",
		"Verify string",
	}
	if !slices.Equal(found, want) {
		t.Errorf("exported results that could carry bytes:\n%s\nwant (reviewed):\n%s", strings.Join(found, "\n"), strings.Join(want, "\n"))
	}
	if len(exportedFields) != 0 {
		t.Errorf("exported struct fields: %v, want none", exportedFields)
	}
	if out := reflect.TypeOf(Verify).Out(0); out != reflect.TypeFor[[]byte]() {
		t.Errorf("Verify returns %v first, want []byte", out)
	}
	for typ, want := range map[reflect.Type][]string{
		reflect.TypeFor[*Envelope](): {"Format", "PayloadType"},
		reflect.TypeFor[*KeySet]():   nil,
	} {
		var methods []string
		for method := range typ.Methods() {
			methods = append(methods, method.Name)
		}
		if !slices.Equal(methods, want) {
			t.Errorf("methods of %v: %v, want %v", typ, methods, want)
		}
	}
}

// typeAccess passes the exported methods of an interface and an exported function type to results, and returns
// the exported fields of an exported struct.
func typeAccess(spec *ast.TypeSpec, results func(string, *ast.FieldList)) []string {
	var fields []string
	switch typ := spec.Type.(type) {
	case *ast.InterfaceType:
		for _, method := range typ.Methods.List {
			if fn, isFunc := method.Type.(*ast.FuncType); isFunc && len(method.Names) == 1 && method.Names[0].IsExported() {
				results(spec.Name.Name+"."+method.Names[0].Name, fn.Results)
			}
		}
	case *ast.FuncType:
		if spec.Name.IsExported() {
			results("type "+spec.Name.Name, typ.Results)
		}
	case *ast.StructType:
		if !spec.Name.IsExported() {
			break
		}
		for _, field := range typ.Fields.List {
			for _, name := range field.Names {
				if name.IsExported() {
					fields = append(fields, spec.Name.Name+"."+name.Name)
				}
			}
			if len(field.Names) == 0 {
				fields = append(fields, spec.Name.Name+" (embedded field)")
			}
		}
	}
	return fields
}

// isErrorsNew reports whether expr is a call of errors.New: the only exported variables are sentinel errors.
func isErrorsNew(expr ast.Expr) bool {
	call, isCall := expr.(*ast.CallExpr)
	if !isCall {
		return false
	}
	return types.ExprString(call.Fun) == "errors.New"
}

// TestEnvelopeFormat: every fmt verb prints an envelope, and the value behind it, without the payload.
func TestEnvelopeFormat(t *testing.T) {
	t.Parallel()
	env, err := ParseEnvelope(readFile(t, exampleDir+"feed.dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "sign.Envelope{signatures: 1}"
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(verb, env); got != want {
			t.Errorf("Sprintf(%q, env) = %q, want %q", verb, got, want)
		}
		if got := fmt.Sprintf(verb, *env); got != want {
			t.Errorf("Sprintf(%q, *env) = %q, want %q", verb, got, want)
		}
	}
}

// FuzzEnvelope: ParseEnvelope and Verify do not panic, an error comes with no envelope and no payload, and an
// accepted envelope names the feed key. The time is after revoked_at of the revoked key, whose signature the seeds
// hold, so a Verify that ignores the revocation fails on the seeds.
func FuzzEnvelope(f *testing.F) {
	for _, v := range buildVectorsForFuzz(f) {
		f.Add([]byte(v))
	}
	ks, err := ParseKeySet(readFileF(f, vectorKeySet))
	if err != nil {
		f.Fatalf("ParseKeySet: %v", err)
	}
	at, err := time.Parse("2006-01-02T15:04:05.000Z", signedAt)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := ParseEnvelope(data)
		if err != nil {
			if env != nil {
				t.Fatal("ParseEnvelope returned an envelope with an error")
			}
			return
		}
		payload, keyID, err := Verify(env, ks, PurposeFeed, at)
		if err != nil && (payload != nil || keyID != "") {
			t.Fatal("Verify returned a payload or a key id with an error")
		}
		if err == nil && keyID != feedKeyID {
			t.Fatalf("Verify accepted a signature under key id %q", keyID)
		}
	})
}

// buildVectorsForFuzz returns the envelopes of the conformance file as the seed corpus.
func buildVectorsForFuzz(f *testing.F) []string {
	f.Helper()
	var out []string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(readFileF(f, vectorFile)), "\n"), "\n") {
		var v vector
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			f.Fatalf("vector line: %v", err)
		}
		out = append(out, v.Envelope)
	}
	return out
}

func readFileF(f *testing.F, path string) []byte {
	f.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		f.Fatalf("read %s: %v", path, err)
	}
	return raw
}

func TestVerifyPurposeMatchesPayloadType(t *testing.T) {
	t.Parallel()
	keys := buildKeySet(t)
	keys.Keys = append(keys.Keys, edKey("test-bundle", "bundle", feedKey()), edKey("test-audit", "audit", feedKey()))
	keys.Keys = append(keys.Keys, edKey("test-unknown", "feed", feedKey()), edKey("test-root", "feed-root", feedKey()), edKey("test-device", "feed", feedKey()))
	ks, err := ParseKeySet(keys.text(t))
	if err != nil {
		t.Fatal(err)
	}
	// ParseKeySet refuses purposes it does not know; set them afterwards to test that Verify refuses them too.
	for i := range ks.keys {
		switch ks.keys[i].id {
		case "test-unknown":
			ks.keys[i].purpose = "unknown"
		case "test-device":
			ks.keys[i].purpose = "device"
		}
	}
	at := mustTime(t, signedAt)
	payload := []byte(`{}`)
	cases := []struct {
		name    string
		typ     string
		purpose Purpose
		key     ed25519.PrivateKey
		id      string
		accept  bool
	}{
		{"feed", feedType, PurposeFeed, feedKey(), feedKeyID, true},
		{"licence", licenceType, PurposeLicence, licenceKey(), licenceKeyID, true},
		{"bundle", "application/vnd.secruna.bundle.v1+json", PurposeBundle, feedKey(), "test-bundle", true},
		{"membership", "application/vnd.secruna.membership.v1+json", PurposeBundle, feedKey(), "test-bundle", true},
		{"bundle key rotation", KeySetPayloadType, PurposeBundle, feedKey(), "test-bundle", true},
		{"root key certifies key set", KeySetPayloadType, PurposeFeedRoot, feedKey(), "test-root", true},
		{"checkpoint", "application/vnd.secruna.checkpoint.v1+json", PurposeAudit, feedKey(), "test-audit", true},
		{"audit export", "application/vnd.secruna.audit-export.v1+json", PurposeAudit, feedKey(), "test-audit", true},
		{"evidence", "application/vnd.secruna.evidence-manifest.v1+json", PurposeAudit, feedKey(), "test-audit", true},
		{"deletion", "application/vnd.secruna.deletion-statement.v1+json", PurposeAudit, feedKey(), "test-audit", true},
		{"feed key signs bundle", "application/vnd.secruna.bundle.v1+json", PurposeFeed, feedKey(), feedKeyID, false},
		{"feed key signs licence", licenceType, PurposeFeed, feedKey(), feedKeyID, false},
		{"licence key signs feed", feedType, PurposeLicence, licenceKey(), licenceKeyID, false},
		{"bundle key signs feed", feedType, PurposeBundle, feedKey(), "test-bundle", false},
		{"audit key signs bundle", "application/vnd.secruna.bundle.v1+json", PurposeAudit, feedKey(), "test-audit", false},
		{"unknown type", "application/vnd.secruna.unknown.v1+json", PurposeFeed, feedKey(), feedKeyID, false},
		{"unknown version", "application/vnd.secruna.feed.v2+json", PurposeFeed, feedKey(), feedKeyID, false},
		{"unknown key purpose", feedType, Purpose("unknown"), feedKey(), "test-unknown", false},
		{"root cannot sign feed", feedType, PurposeFeedRoot, feedKey(), "test-root", false},
		{"device cannot sign DSSE", feedType, Purpose("device"), feedKey(), "test-device", false},
		{"unknown purpose", feedType, Purpose("unknown"), feedKey(), feedKeyID, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := ParseEnvelope([]byte(signed(c.key, c.id, c.typ, payload).text(t)))
			if err != nil {
				t.Fatal(err)
			}
			got, id, err := Verify(env, ks, c.purpose, at)
			if c.accept {
				if err != nil || !bytes.Equal(got, payload) || id != c.id {
					t.Errorf("Verify = %q, %q, %v", got, id, err)
				}
			} else if err == nil || got != nil || id != "" {
				t.Errorf("Verify returned payload %q, key %q, error %v", got, id, err)
			} else {
				want := ErrPayloadType
				if c.name == "unknown purpose" {
					want = ErrWrongPurpose
				}
				if !errors.Is(err, want) {
					t.Errorf("Verify error %v, want %v", err, want)
				}
			}
		})
	}
}
