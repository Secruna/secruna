// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// MaxKeySetBytes is the largest key set text that ParseKeySet reads.
const MaxKeySetBytes = 64 << 10

const (
	keySetSchema = "secruna.keyset/v1"
	maxKeys      = 16
	maxKeyIDLen  = 96
	// timeLayout is the wire format of conventions §2: RFC 3339 in UTC with milliseconds and the literal Z.
	timeLayout = "2006-01-02T15:04:05.000Z"

	algEd25519 = "ed25519"
	algP256    = "ecdsa-p256-sha256"
)

// Purpose is the one purpose of a key (conventions §5.2). Verify accepts a signature only from a key whose
// purpose equals the purpose that the caller asks for.
type Purpose string

// The purposes of keys that sign DSSE envelopes (conventions §5.2, ADR 0012, ADR 0022).
const (
	PurposeFeedRoot Purpose = "feed-root"
	PurposeFeed     Purpose = "feed"
	PurposeLicence  Purpose = "licence"
	PurposeBundle   Purpose = "bundle"
	PurposeAudit    Purpose = "audit"
)

// knownPurpose reports whether p is one of the purposes above, the ones that ParseKeySet accepts.
func knownPurpose(p Purpose) bool {
	switch p {
	case PurposeFeedRoot, PurposeFeed, PurposeLicence, PurposeBundle, PurposeAudit:
		return true
	}
	return false
}

// keySetMember reports whether name is a member name of a key set document or of its keys, spelt as keySetDoc
// and keyDoc spell it. DisallowUnknownFields has already checked on which level each one stands.
func keySetMember(name string) bool {
	switch name {
	case "schema", "org_id", "issued_at", "note", "keys",
		"kid", "alg", "purpose", "public_key", "not_before", "not_after", "revoked_at":
		return true
	}
	return false
}

// Errors of ParseKeySet and Verify.
var (
	// ErrKeySet: the text is not a usable secruna.keyset/v1 document.
	ErrKeySet = errors.New("sign: invalid key set")
	// ErrUnknownKey: the key id of a signature is not in the key set.
	ErrUnknownKey = errors.New("sign: key id is not in the key set")
	// ErrWrongPurpose: the key of a signature has another purpose than the one asked for.
	ErrWrongPurpose = errors.New("sign: key has another purpose")
	// ErrKeyNotValid: the time is before not_before or after not_after of the key.
	ErrKeyNotValid = errors.New("sign: key is not valid at the given time")
	// ErrKeyRevoked: the time is at or after revoked_at of the key.
	ErrKeyRevoked = errors.New("sign: key is revoked")
	// ErrUnsupportedAlgorithm: the key has an algorithm that this package does not verify. ParseKeySet refuses
	// such a key, so a key set that it returned never leads here.
	ErrUnsupportedAlgorithm = errors.New("sign: key algorithm is not supported")
	// ErrSignedWithoutPAE: the signature verifies over the bare payload, not over the pre-authentication encoding.
	ErrSignedWithoutPAE = errors.New("sign: signature covers the payload without the pre-authentication encoding")
	// ErrMalformedSignature: the signature is not a well-formed Ed25519 signature: it is not 64 bytes, or its
	// scalar S is not below the group order (RFC 8032 §5.1.7). The envelope is rejected as for a mismatch. A
	// signature under a P-256 key that is not ASN.1 DER is an ErrSignatureMismatch.
	ErrMalformedSignature = errors.New("sign: signature is not a well-formed Ed25519 signature")
	// ErrSignatureMismatch: a well-formed signature does not verify under the key. A changed payload and a
	// changed signature point R both end here; a verifier cannot tell them apart.
	ErrSignatureMismatch = errors.New("sign: signature does not verify")
)

// KeySet is a parsed secruna.keyset/v1 document: the public keys that Verify may accept.
type KeySet struct {
	keys []key
}

type key struct {
	id        string
	alg       string
	purpose   Purpose
	public    []byte
	notBefore time.Time
	notAfter  time.Time
	revoked   bool
	revokedAt time.Time
}

// keySetDoc and keyDoc are the wire form of schemas/keyset-v1 (policy-language C.4).
type keySetDoc struct {
	Schema   string   `json:"schema"`
	OrgID    string   `json:"org_id"`
	IssuedAt string   `json:"issued_at"`
	Note     string   `json:"note"`
	Keys     []keyDoc `json:"keys"`
}

type keyDoc struct {
	Kid       string  `json:"kid"`
	Alg       string  `json:"alg"`
	Purpose   string  `json:"purpose"`
	PublicKey string  `json:"public_key"`
	NotBefore string  `json:"not_before"`
	NotAfter  string  `json:"not_after"`
	RevokedAt *string `json:"revoked_at"`
}

// ParseKeySet parses the JSON text of a key set (conventions §5.1). It checks what Verify relies on: member
// names spelt exactly and not repeated, no null, the schema name, 1 to 16 keys, unique non-empty key ids, a
// known algorithm, one of the purposes of this package, canonical base64 of the
// public key (32 bytes for ed25519, the SubjectPublicKeyInfo DER of a P-256 key for ecdsa-p256-sha256), and the
// timestamps. It returns no key set with an error. The caller decides
// whether the key set is trusted: ParseKeySet does not verify where it comes from.
func ParseKeySet(data []byte) (*KeySet, error) {
	if len(data) > MaxKeySetBytes {
		return nil, ErrTooLarge
	}
	var doc keySetDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: not a key set document", ErrKeySet)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the document", ErrKeySet)
	}
	// encoding/json matches member names in any case, lets the last of repeated members win and reads null as
	// absent. The document has decoded, so it is at most three levels deep; read it again strictly.
	if err := (reader{json.NewDecoder(bytes.NewReader(data))}).strict(); err != nil {
		return nil, fmt.Errorf("%w: a member is repeated, misspelt or null", ErrKeySet)
	}
	if doc.Schema != keySetSchema || len(doc.Keys) == 0 || len(doc.Keys) > maxKeys {
		return nil, fmt.Errorf("%w: schema %s with 1 to %d keys is required", ErrKeySet, keySetSchema, maxKeys)
	}
	ks := &KeySet{}
	for i, d := range doc.Keys {
		k, err := parseKey(d)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %w", ErrKeySet, i, err)
		}
		if ks.find(k.id) != nil {
			return nil, fmt.Errorf("%w: key %d repeats a key id", ErrKeySet, i)
		}
		ks.keys = append(ks.keys, k)
	}
	return ks, nil
}

func parseKey(d keyDoc) (key, error) {
	k := key{id: d.Kid, alg: d.Alg, purpose: Purpose(d.Purpose)}
	if k.id == "" || len(k.id) > maxKeyIDLen || !knownPurpose(k.purpose) {
		return key{}, errors.New("kid and a known purpose are required")
	}
	var err error
	if k.public, err = decodeBase64(d.PublicKey); err != nil {
		return key{}, err
	}
	switch k.alg {
	case algEd25519:
		if len(k.public) != ed25519.PublicKeySize {
			return key{}, errors.New("public_key is not 32 bytes")
		}
	case algP256:
		if !isP256PublicKey(k.public) {
			return key{}, errors.New("public_key is not the SubjectPublicKeyInfo of a P-256 key")
		}
	default:
		return key{}, errors.New("unknown algorithm")
	}
	if k.notBefore, err = time.Parse(timeLayout, d.NotBefore); err != nil {
		return key{}, errors.New("not_before is not a timestamp")
	}
	if k.notAfter, err = time.Parse(timeLayout, d.NotAfter); err != nil || k.notAfter.Before(k.notBefore) {
		return key{}, errors.New("not_after is not a timestamp at or after not_before")
	}
	if d.RevokedAt != nil {
		k.revoked = true
		if k.revokedAt, err = time.Parse(timeLayout, *d.RevokedAt); err != nil {
			return key{}, errors.New("revoked_at is not a timestamp")
		}
	}
	return k, nil
}

func (ks *KeySet) find(id string) *key {
	if ks == nil {
		return nil
	}
	for i := range ks.keys {
		if ks.keys[i].id == id {
			return &ks.keys[i]
		}
	}
	return nil
}

// Verify returns the payload of the envelope and the id of the key that signed it, when at least one signature
// verifies under a key that the key set accepts: the key id of the signature is in the key set, the key has the
// given purpose, at is within not_before and not_after (both included) and before revoked_at, and the signature
// is pure Ed25519 over PAE or P-256 ECDSA over SHA-256(PAE), with an ASN.1 DER signature. Signatures are tried in
// the order of the envelope and the first that verifies wins.
//
// In every other case Verify returns no payload, no key id and an error that wraps the reason of every
// signature. The time is the caller's: the package never reads the clock. Verify compares the payload
// type against the key purpose and does not parse the payload.
//
// Revocation is judged at that time too. When the time comes from the payload, the signer chose it, and the holder
// of a revoked key can backdate a document to before revoked_at. A caller for which a revocation ends all trust in
// the key must refuse its signatures whatever the time, as FeedKeys.Verify and VerifyRotation do.
//
// Verify trusts the key set that the caller passes and does not call CheckRelease: it accepts a signature by a
// public test key in a release build too. Accept and VerifyRotation refuse such a key set; use them for documents
// and rotations.
func Verify(env *Envelope, ks *KeySet, purpose Purpose, at time.Time) (payload []byte, keyID string, err error) {
	if env == nil || len(env.signatures) == 0 {
		return nil, "", ErrNoSignatures
	}
	message := pae(env.payloadType, env.payload)
	var reasons []error
	for i, s := range env.signatures {
		reason := ks.check(s, purpose, env.payloadType, at, message, env.payload)
		if reason == nil {
			return bytes.Clone(env.payload), s.keyID, nil
		}
		reasons = append(reasons, fmt.Errorf("signature %d: %w", i, reason))
	}
	return nil, "", fmt.Errorf("sign: no signature is accepted: %w", errors.Join(reasons...))
}

// check returns nil when the signature verifies over message under a key that the key set accepts.
func (ks *KeySet) check(s signature, purpose Purpose, payloadType string, at time.Time, message, payload []byte) error {
	k := ks.find(s.keyID)
	switch {
	case k == nil:
		return ErrUnknownKey
	case k.purpose != purpose:
		return ErrWrongPurpose
	case !purposeAcceptsType(k.purpose, payloadType):
		return ErrPayloadType
	case at.Before(k.notBefore) || at.After(k.notAfter):
		return ErrKeyNotValid
	case k.revoked && !at.Before(k.revokedAt):
		return ErrKeyRevoked
	}
	switch k.alg {
	case algEd25519:
		if len(k.public) != ed25519.PublicKeySize {
			return ErrUnsupportedAlgorithm
		}
		if !wellFormedEd25519(s.sig) {
			return ErrMalformedSignature
		}
		if ed25519.Verify(k.public, message, s.sig) {
			return nil
		}
		if ed25519.Verify(k.public, payload, s.sig) {
			// Diagnosis only: the signer skipped the pre-authentication encoding. The envelope stays rejected.
			return ErrSignedWithoutPAE
		}
	case algP256:
		if verifyP256(k.public, message, s.sig) {
			return nil
		}
		if verifyP256(k.public, payload, s.sig) {
			return ErrSignedWithoutPAE
		}
	default:
		return ErrUnsupportedAlgorithm
	}
	return ErrSignatureMismatch
}

// strict reads one JSON value and returns an error for a repeated member, a member name that keySetMember does not
// know, or a null.
func (r reader) strict() error {
	tok, err := r.dec.Token()
	if err != nil || tok == nil {
		return fmt.Errorf("%w: null or unreadable value", ErrMalformed)
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	seen := map[string]bool{}
	for r.dec.More() {
		if d == '{' {
			name, err := r.str()
			if err != nil || seen[name] || !keySetMember(name) {
				return fmt.Errorf("%w: repeated or unknown member", ErrMalformed)
			}
			seen[name] = true
		}
		if err := r.strict(); err != nil {
			return err
		}
	}
	_, err = r.dec.Token()
	return err
}

// verifies reports whether sig is a valid signature of message under k, for either algorithm, whatever the time.
func (k *key) verifies(message, sig []byte) bool {
	switch k.alg {
	case algEd25519:
		return len(k.public) == ed25519.PublicKeySize && ed25519.Verify(k.public, message, sig)
	case algP256:
		return verifyP256(k.public, message, sig)
	}
	return false
}

// wellFormedEd25519 reports whether sig is 64 bytes with S (the second half) below the group order. It only
// classifies a rejection: crypto/ed25519 makes the same checks, and only ed25519.Verify accepts.
func wellFormedEd25519(sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	// The order L = 2^252 + 27742317777372353535851937790883648493 of the base point, little-endian as S.
	groupOrder := [32]byte{
		0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
	}
	for i := 31; i >= 0; i-- {
		if s, l := sig[32+i], groupOrder[i]; s != l {
			return s < l
		}
	}
	return false // S == L
}

// purposeAcceptsType lists the documented DSSE types; unknown types fail closed.
func purposeAcceptsType(p Purpose, typ string) bool {
	switch p {
	case PurposeFeedRoot:
		return typ == KeySetPayloadType
	case PurposeFeed:
		return typ == FeedPayloadType || typ == ReleaseDigestsPayloadType
	case PurposeLicence:
		return typ == "application/vnd.secruna.licence.v1+json"
	case PurposeBundle:
		return typ == "application/vnd.secruna.bundle.v1+json" || typ == "application/vnd.secruna.membership.v1+json" || typ == KeySetPayloadType
	case PurposeAudit:
		return typ == "application/vnd.secruna.checkpoint.v1+json" || typ == "application/vnd.secruna.audit-export.v1+json" || typ == "application/vnd.secruna.evidence-manifest.v1+json" || typ == "application/vnd.secruna.deletion-statement.v1+json"
	default:
		return false
	}
}
