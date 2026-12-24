// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ecdh"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// ErrTestKey is the error of CheckRelease: the key set lists a key of the design examples, derived from a public
// seed (ADR 0012), and this is a release build, a build without the tag testkeys. The error names the key ids.
var ErrTestKey = errors.New("sign: key set lists test keys, which a release build refuses")

// LoadKeySet parses and validates a secruna.keyset/v1 document (conventions §5.1, policy-language C.4):
// what ParseKeySet checks, the JSON Schema keyset-v1 (at most 16 keys, the kid pattern, the purposes bundle,
// audit, feed, feed-root and licence, org_id, issued_at and note), and for ecdsa-p256-sha256 a
// SubjectPublicKeyInfo DER of a P-256 key. On failure it returns no key set and an error that wraps ErrKeySet, names
// the JSON pointer and keyword of a failed schema rule, and carries no value of the input. Like ParseKeySet it does
// not decide whether the key set is trusted.
func LoadKeySet(data []byte) (*KeySet, error) {
	ks, err := ParseKeySet(data)
	if err != nil {
		if errors.Is(err, ErrKeySet) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	if err := schema.Validate("keyset-v1", data); err != nil {
		// The text is JSON pointers and keywords; ParseKeySet has refused every member name that is not in the schema.
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	for i, k := range ks.keys {
		if k.alg == algP256 && !isP256PublicKey(k.public) {
			return nil, fmt.Errorf("%w: key %d: public_key is not the SubjectPublicKeyInfo of a P-256 key", ErrKeySet, i)
		}
	}
	return ks, nil
}

// subjectPublicKeyInfo is the ASN.1 form of RFC 5280 §4.1.2.7 for an elliptic-curve key (RFC 5480 §2): the
// algorithm id-ecPublicKey with the named curve as parameter, and the point.
type subjectPublicKeyInfo struct {
	Algorithm struct {
		Algorithm, Curve asn1.ObjectIdentifier
	}
	PublicKey asn1.BitString
}

// isP256PublicKey reports whether der is exactly the DER of a SubjectPublicKeyInfo of an uncompressed point on
// P-256. It uses encoding/asn1 and crypto/ecdh rather than crypto/x509, which imports network packages (rule R3).
func isP256PublicKey(der []byte) bool {
	oidECPublicKey := asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP256 := asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 || !spki.Algorithm.Algorithm.Equal(oidECPublicKey) ||
		!spki.Algorithm.Curve.Equal(oidP256) || spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return false
	}
	if canonical, err := asn1.Marshal(spki); err != nil || !bytes.Equal(canonical, der) {
		return false
	}
	_, err = ecdh.P256().NewPublicKey(spki.PublicKey.Bytes)
	return err == nil
}

// testKeyMark is a key of the design examples: the label whose SHA-256 is the seed (the Ed25519 seed, or the P-256
// private scalar), and the public key as the key set lists it.
type testKeyMark struct {
	seed   string
	public []byte
}

// testKeyMarks lists the test keys of the key sets that the repository publishes: the design examples
// (docs/examples: bundle, audit, scan, evidence, guard), the conformance vectors and test fixtures (testdata), and
// the test feed-root key of pkg/sign/keysets. Anyone can sign with them. The licence test key of the conformance
// vectors and of the licence example is not marked yet: the platform verifies that example in its untagged tests.
func testKeyMarks() []testKeyMark {
	return []testKeyMark{
		{"secruna-bundle-TEST-ONLY-key-do-not-trust", rawKey("56jynHXQ6NtKUzqZ4UDdi3WFp4s/pTV7gz+4/tHP1uE=")},
		{"secruna-audit-TEST-ONLY-key-do-not-trust", rawKey("kQ/i1ApxYD+ox2fvmJ+WaSarN26Y8335dFjAB95TJFI=")},
		{"secruna-feed-TEST-ONLY-key-do-not-trust", rawKey("hyqQPPcN5UAZYoe5LKstw8u5Zmm22OGRqi1kJZbXJoU=")},
		{"secruna-feed-root-TEST-ONLY-key-do-not-trust", rawKey("sQb8zuj8+N7FmzL+3XW6vcuimevZI/ecL5BDi4uP4yY=")},
		{"secruna-feed-revoked-TEST-ONLY-key-do-not-trust", rawKey("eOqkFxvVw85aHZKCarGzeentquQ3O8sKqG6VVeQQx4w=")},
		{"secruna-feed-p256-TEST-ONLY-key-do-not-trust", rawKey("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfA5KfSbthrV7fBhjkSLd4LzRj6vyW5uazjS9ugEvbzRpCNqV87aAWi1/4oz4P/oG7coDtXXKieod22DH2aub9Q==")},
	}
}

// rawKey decodes a constant of testKeyMarks; the test of the marks checks every constant against its seed.
func rawKey(text string) []byte {
	raw, _ := base64.StdEncoding.DecodeString(text)
	return raw
}

// CheckRelease returns an error that wraps ErrTestKey and names every marked test key of the key set when this is
// a release build (no tag testkeys, keysets.TestKeys is false); in a build with the tag it returns nil. An absent
// key set is an error in both builds. Accept and VerifyRotation call it first. Verify, ParseKeySet and LoadKeySet do
// not: a caller that passes a key set from outside the build to Verify calls CheckRelease itself.
func CheckRelease(ks *KeySet) error {
	return refuseTestKeys(ks, !keysets.TestKeys)
}

func refuseTestKeys(ks *KeySet, release bool) error {
	if ks == nil {
		return fmt.Errorf("%w: no key set", ErrKeySet)
	}
	if !release {
		return nil
	}
	var named []string
	for _, k := range ks.keys {
		for _, m := range testKeyMarks() {
			if bytes.Equal(k.public, m.public) {
				named = append(named, strconv.Quote(k.id))
				break
			}
		}
	}
	if len(named) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrTestKey, strings.Join(named, ", "))
}

// The key-set half of the Scan v0.1 verification subset (conventions §5.1 and §5.2, ADR 0022): a
// payload type is signed by keys of one purpose, and a key is asked at the timestamp that the signed document
// carries. A feed (FeedPayloadType) needs a key of purpose feed that is valid at published_at; the key set that
// lists the feed keys (KeySetPayloadType) needs a key of purpose feed-root that is valid at issued_at.

// The payload types that this release verifies. A release digest list (the SHA-256 digests of the published
// secruna binaries) is signed by a feed key at published_at like a feed, but has its own type, so that a feed reader
// never accepts a digest list and a digest-list reader never accepts a feed.
const (
	FeedPayloadType           = "application/vnd.secruna.feed.v1+json"
	KeySetPayloadType         = "application/vnd.secruna.keyset.v1+json"
	ReleaseDigestsPayloadType = "application/vnd.secruna.release-digests.v1+json"
)

// Errors of CertifyFeedKeys, EmbeddedFeedKeys and FeedKeys.Check.
var (
	// ErrPayloadType: the envelope has another payload type than the one that the purpose of the keys signs.
	ErrPayloadType = errors.New("sign: envelope has another payload type")
	// ErrNoTimestamp: the payload is not the RFC 8785 form of a JSON document with the timestamp (published_at of
	// a feed, issued_at of a key set) in the format of conventions §2, so no key can be asked at its time.
	ErrNoTimestamp = errors.New("sign: payload is not canonical JSON with a timestamp")
	// ErrNotCertified: the feed key set is not usable, because its envelope does not verify under a feed-root
	// key of the root key set, or because there is no certified key set at all.
	ErrNotCertified = errors.New("sign: key set is not certified by a feed-root key")
	// ErrSignedByRoot: a signature of a rejected feed names a feed-root key. That key signs key sets only.
	ErrSignedByRoot = errors.New("sign: feed is signed by a feed-root key, which signs key sets only")
	// ErrAlgorithmNotAvailable: the key of a signature is parsed, but its algorithm (ecdsa-p256-sha256) is not
	// verified before part G1A. An error that wraps it wraps ErrUnsupportedAlgorithm as well.
	ErrAlgorithmNotAvailable = errors.New("sign: algorithm not available in this release")
	// ErrNoEmbeddedKeys: this build embeds no key set (pkg/sign/keysets), so it verifies no feed.
	ErrNoEmbeddedKeys = errors.New("sign: this build embeds no key set")
)

// FeedKeys is the key hierarchy of the known-bad feed (ADR 0022): a root key set, and the feed key set whose
// envelope verified under it. Only CertifyFeedKeys and EmbeddedFeedKeys return a FeedKeys that accepts a feed; a
// FeedKeys built otherwise (the zero value, new(FeedKeys) or nil) accepts none and returns ErrNotCertified.
type FeedKeys struct {
	root, feed *KeySet
	version    int // the version member of the feed key set; 0 when absent (Scan v0.1)
}

// CertifyFeedKeys returns the feed keys of an envelope that carries a key set, when a signature verifies under a
// key of root that has the purpose feed-root, is valid at issued_at of the key set and is not revoked then. In
// every other case it returns no keys and an error that wraps ErrNotCertified and the reason. The caller decides
// that root is trusted; EmbeddedFeedKeys does it for the key sets of the build.
func CertifyFeedKeys(root *KeySet, env *Envelope) (*FeedKeys, error) {
	payload, _, _, err := accept(env, root, KeySetPayloadType, PurposeFeedRoot, "issued_at")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotCertified, err)
	}
	version, rest, err := splitVersion(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotCertified, err)
	}
	feed, err := ParseKeySet(rest)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotCertified, err)
	}
	return &FeedKeys{root: root, feed: feed, version: version}, nil
}

// The rotation of the feed keys (ADR 0022 decisions 2 and 3, scan-engine §8.8 verification step 1):
// a newer key set, signed by a feed-root key of the same root and with a higher version, replaces the feed key
// set in use. It introduces signing keys and revokes them (revoked_at) without a new binary.

// MaxFeedKeyValidity is the longest validity of a feed signing key from not_before to not_after (ADR 0022).
const MaxFeedKeyValidity = 400 * 24 * time.Hour

// Errors of Rotate.
var (
	// ErrKeySetReplay: the offered key set has a lower version than the one in use (a replay of an old key set).
	ErrKeySetReplay = errors.New("sign: key set version is lower than the one in use")
	// ErrKeySetCurrent: the offered key set has the version of the one in use; it is not accepted again.
	ErrKeySetCurrent = errors.New("sign: key set version is the one in use")
	// ErrKeyLifetime: a feed key of the offered key set is valid for more than MaxFeedKeyValidity.
	ErrKeyLifetime = errors.New("sign: feed key is valid for more than 400 days")
)

// Version is the version of the certified feed key set: its member version, 0 when absent (the key set of Scan
// v0.1) and for nil.
func (f *FeedKeys) Version() int {
	if f == nil {
		return 0
	}
	return f.version
}

// Rotate returns the feed keys of env, a key-set envelope offered beside the feed, when it is certified by a
// feed-root key of the same root as f (CertifyFeedKeys), its version is higher than f.Version(), no key of
// purpose feed is valid for more than MaxFeedKeyValidity, and it passes CheckRelease. Otherwise it returns no
// keys and an error: ErrNotCertified, ErrKeySetReplay, ErrKeySetCurrent, ErrKeyLifetime or ErrTestKey. The root
// never changes: only the build decides it.
func (f *FeedKeys) Rotate(env *Envelope) (*FeedKeys, error) {
	if f == nil || f.root == nil || f.feed == nil {
		return nil, ErrNotCertified
	}
	next, err := CertifyFeedKeys(f.root, env)
	if err != nil {
		return nil, err
	}
	switch {
	case next.version < f.version:
		return nil, fmt.Errorf("%w: version %d, in use %d", ErrKeySetReplay, next.version, f.version)
	case next.version == f.version:
		return nil, ErrKeySetCurrent
	}
	for i, k := range next.feed.keys {
		if k.purpose == PurposeFeed && k.notAfter.Sub(k.notBefore) > MaxFeedKeyValidity {
			return nil, fmt.Errorf("%w: key %d", ErrKeyLifetime, i)
		}
	}
	if err := CheckRelease(next.feed); err != nil {
		return nil, err
	}
	return next, nil
}

// splitVersion returns the member version of a key-set payload and the payload without it, for ParseKeySet. The
// schema keyset-v1 of the design does not list version yet (scan-engine §8.8 does),
// so only the feed key set, which CertifyFeedKeys reads, carries it. A payload without version is version 0.
func splitVersion(payload []byte) (int, []byte, error) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(payload, &doc) != nil {
		return 0, nil, fmt.Errorf("%w: not a key set document", ErrKeySet)
	}
	raw, ok := doc["version"]
	if !ok {
		return 0, payload, nil
	}
	var version int
	if string(raw) == "null" || json.Unmarshal(raw, &version) != nil || version < 0 {
		return 0, nil, fmt.Errorf("%w: version is not a non-negative integer", ErrKeySet)
	}
	delete(doc, "version")
	rest, err := json.Marshal(doc)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: not a key set document", ErrKeySet)
	}
	return version, rest, nil
}

// EmbeddedFeedKeys returns the feed keys of this build: the embedded feed key set, certified by the embedded
// feed-root key set. Only the build decides which key sets these are; nothing at run time changes them. A build
// that embeds none returns ErrNoEmbeddedKeys.
func EmbeddedFeedKeys() (*FeedKeys, error) {
	rootText, feedText := keysets.FeedRoot(), keysets.FeedKeySet()
	if rootText == "" || feedText == "" {
		return nil, ErrNoEmbeddedKeys
	}
	root, err := ParseKeySet([]byte(rootText))
	if err != nil {
		return nil, fmt.Errorf("%w: the embedded feed-root key set: %w", ErrNotCertified, err)
	}
	env, err := ParseEnvelope([]byte(feedText))
	if err != nil {
		return nil, fmt.Errorf("%w: the embedded feed key set: %w", ErrNotCertified, err)
	}
	return CertifyFeedKeys(root, env)
}

// Verify returns a feed payload and signer only after checking the certified hierarchy, payload type and
// published_at. Callers cannot select a different timestamp or extract the certified keys for generic Verify.
func (f *FeedKeys) Verify(env *Envelope) (payload []byte, keyID string, err error) {
	payload, keyID, _, err = f.verify(env, FeedPayloadType)
	return payload, keyID, err
}

// VerifyReleaseDigests returns the payload of a release digest list (ReleaseDigestsPayloadType) and its signer under
// the same rules as Verify: a certified feed key, valid and not revoked at published_at. It accepts no other type.
func (f *FeedKeys) VerifyReleaseDigests(env *Envelope) (payload []byte, keyID string, err error) {
	payload, keyID, _, err = f.verify(env, ReleaseDigestsPayloadType)
	return payload, keyID, err
}

// Check accepts a feed envelope: its payload type is FeedPayloadType, and a signature verifies under a key of
// the certified key set that has the purpose feed, is valid at published_at of the feed and is not revoked.
// A revoked feed key is rejected even when published_at precedes revoked_at.
// It returns published_at and the id of that key; f.Verify(env) returns the verified payload. In every other
// case it returns the zero time, no key id and the reason: ErrWrongPurpose,
// ErrKeyNotValid, ErrKeyRevoked, ErrAlgorithmNotAvailable and the other errors of Verify, ErrPayloadType,
// ErrNoTimestamp, ErrNotCertified without feed keys, and ErrSignedByRoot when a signature names a feed-root key.
func (f *FeedKeys) Check(env *Envelope) (publishedAt time.Time, keyID string, err error) {
	_, keyID, publishedAt, err = f.verify(env, FeedPayloadType)
	return publishedAt, keyID, err
}

func (f *FeedKeys) verify(env *Envelope, payloadType string) ([]byte, string, time.Time, error) {
	if f == nil || f.root == nil || f.feed == nil {
		return nil, "", time.Time{}, ErrNotCertified
	}
	// The signer controls published_at, so it cannot determine whether a revocation applies.
	// Exclude revoked signatures without mutating the envelope or rejecting a valid co-signature.
	active := env
	var revoked error
	if env != nil {
		copyEnv := *env
		copyEnv.signatures = nil
		for _, s := range env.signatures {
			if k := f.feed.find(s.keyID); k != nil && k.revoked {
				revoked = ErrKeyRevoked
			} else {
				copyEnv.signatures = append(copyEnv.signatures, s)
			}
		}
		active = &copyEnv
	}
	payload, keyID, publishedAt, err := accept(active, f.feed, payloadType, PurposeFeed, "published_at")
	if err == nil {
		return payload, keyID, publishedAt, nil
	}
	if revoked != nil {
		err = errors.Join(err, revoked)
	}
	if env != nil && f.signedByRoot(env) {
		return nil, "", time.Time{}, fmt.Errorf("%w: %w", ErrSignedByRoot, err)
	}
	return nil, "", time.Time{}, err
}

// signedByRoot reports whether a signature of env names a feed-root key of the root key set or verifies under one,
// whatever key id it names.
func (f *FeedKeys) signedByRoot(env *Envelope) bool {
	message := pae(env.payloadType, env.payload)
	for _, s := range env.signatures {
		if k := f.root.find(s.keyID); k != nil && k.purpose == PurposeFeedRoot {
			return true
		}
		for i := range f.root.keys {
			if k := &f.root.keys[i]; k.purpose == PurposeFeedRoot && k.verifies(message, s.sig) {
				return true
			}
		}
	}
	return false
}

// accept verifies an envelope of one payload type under the keys of one purpose, at the timestamp that the
// payload carries in member. The payload is read only after a signature over it verifies under a key of the
// purpose; the timestamp then chooses the time at which Verify asks the keys. The timestamp and
// the payload are returned only when Verify accepted a signature over the same bytes.
func accept(env *Envelope, ks *KeySet, payloadType string, purpose Purpose, member string) ([]byte, string, time.Time, error) {
	if env == nil {
		return nil, "", time.Time{}, ErrNoSignatures
	}
	if env.payloadType != payloadType {
		return nil, "", time.Time{}, ErrPayloadType
	}
	if err := authenticated(env, ks, purpose); err != nil {
		if errors.Is(err, ErrUnsupportedAlgorithm) {
			err = fmt.Errorf("%w: %w", ErrAlgorithmNotAvailable, err)
		}
		return nil, "", time.Time{}, err
	}
	at, err := stamp(env.payload, member)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	payload, keyID, err := Verify(env, ks, purpose, at)
	if errors.Is(err, ErrUnsupportedAlgorithm) {
		err = fmt.Errorf("%w: %w", ErrAlgorithmNotAvailable, err)
	}
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return payload, keyID, at, nil
}

// authenticated returns nil when a signature of the envelope verifies over its payload under a key of ks with the
// purpose, whatever the time. Otherwise it returns the reason of every signature, as Verify does, without the
// validity and revocation of the key: each key is asked at its own not_before, since the payload that carries the
// time is not read before it is authenticated.
func authenticated(env *Envelope, ks *KeySet, purpose Purpose) error {
	if len(env.signatures) == 0 {
		return ErrNoSignatures
	}
	message := pae(env.payloadType, env.payload)
	reasons := make([]error, 0, len(env.signatures))
	for i, s := range env.signatures {
		reason := ErrUnknownKey
		if k := ks.find(s.keyID); k != nil {
			if k.purpose == purpose && k.verifies(message, s.sig) {
				return nil
			}
			if reason = ks.check(s, purpose, env.payloadType, k.notBefore, message, env.payload); reason == nil {
				reason = ErrSignatureMismatch // unreachable: check accepts only what k.verifies accepted above
			}
		}
		reasons = append(reasons, fmt.Errorf("signature %d: %w", i, reason))
	}
	return fmt.Errorf("sign: no signature is accepted: %w", errors.Join(reasons...))
}

// stamp returns the timestamp that the payload has in member. The payload must be its own RFC 8785 form
// (conventions §5.1): then no member occurs twice, and every reader of the payload sees this timestamp.
func stamp(payload []byte, member string) (time.Time, error) {
	canonical, err := canon.Transform(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return time.Time{}, ErrNoTimestamp
	}
	var (
		doc  map[string]json.RawMessage
		text string
	)
	if json.Unmarshal(payload, &doc) != nil || json.Unmarshal(doc[member], &text) != nil {
		return time.Time{}, ErrNoTimestamp
	}
	at, err := time.Parse(timeLayout, text)
	if err != nil {
		return time.Time{}, ErrNoTimestamp
	}
	return at, nil
}
