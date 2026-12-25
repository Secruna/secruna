// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
)

// Verification of a key-set rotation (policy-language C.7, conventions §5.1 and §5.2, ADR 0012
// decision 5): a new key set is accepted only when a bundle key of the pinned key set signs it, valid and not
// revoked at its issued_at, and every key of the new set has the purpose bundle.

// rotation returns the envelope of a key set with keys, issued at issued ("" leaves issued_at out), signed by the
// signers in order.
func rotation(t *testing.T, issued string, keys []keyJSON, signers ...signer) *Envelope {
	t.Helper()
	payload, err := canon.Marshal(feedSetJSON{Schema: "secruna.keyset/v1", IssuedAt: issued, Keys: keys})
	if err != nil {
		t.Fatalf("canonical key set: %v", err)
	}
	return multiSigned(t, KeySetPayloadType, payload, signers...)
}

// TestRotationAccepted: the scheduled rotation of C.7. The pinned
// set has key 1; Control publishes a set with keys 1 and 2, signed by key 1. The new set is accepted, and key 2 is
// accepted under the new set and not under the pinned one.
func TestRotationAccepted(t *testing.T) {
	t.Parallel()
	key1, key2 := orgEdKey("bundle-1", "bundle"), orgEdKey("bundle-2", "bundle")
	pinned := loadSet(t, key1)
	for _, signers := range [][]signer{
		{{name: "bundle-1"}},
		{{name: "bundle-2"}, {name: "bundle-1"}}, // rotation overlap: the new key signs too
	} {
		next, err := VerifyRotation(pinned, rotation(t, artefactAt, []keyJSON{key1, key2}, signers...))
		if err != nil || next == nil || len(next.keys) != 2 {
			t.Fatalf("signers %v: key set %v, error %v; want the new key set with two keys", signers, next, err)
		}
		env := multiSigned(t, bundleType, artefact(t), signer{name: "bundle-2"})
		if _, kid, err := Accept(env, next); err != nil || kid != "test-bundle-2" {
			t.Fatalf("bundle signed by the new key under the new key set: key %q, error %v", kid, err)
		}
		if _, _, err := Accept(env, pinned); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("bundle signed by the new key under the pinned key set: %v, want ErrUnknownKey", err)
		}
	}
	t.Log("rotation signed by the pinned key: accepted")
}

// TestRotationRejected covers the rejected rotations: each returns
// no key set, wraps the named error and has the rejection value of policy-language C.5.
func TestRotationRejected(t *testing.T) {
	t.Parallel()
	key1, key2 := orgEdKey("bundle-1", "bundle"), orgEdKey("bundle-2", "bundle")
	pinned := loadSet(t, key1,
		withTimes(orgEdKey("bundle-revoked", "bundle"), "", revokedAt),
		orgEdKey("audit-1", "audit"),
	)
	many := make([]keyJSON, 17)
	for i := range many {
		many[i] = orgEdKey("bundle-1"+string(rune('a'+i)), "bundle")
	}
	bundleEnv := multiSigned(t, bundleType, artefact(t), signer{name: "bundle-1"})
	for _, tc := range []struct {
		name      string
		env       *Envelope
		want      error
		rejection string
	}{
		{"signed by an unknown key", rotation(t, artefactAt, []keyJSON{key1, key2}, signer{name: "bundle-9"}), ErrUnknownKey, "unknown_key"},
		{"signed by the new key only", rotation(t, artefactAt, []keyJSON{key1, key2}, signer{name: "bundle-2"}), ErrUnknownKey, "unknown_key"},
		{"unknown key and a broken signature of the pinned key", rotation(t, artefactAt, []keyJSON{key1, key2}, signer{name: "bundle-9"}, signer{name: "bundle-1", broken: true}), ErrSignatureMismatch, "signature_invalid"},
		{"signed by a pinned key revoked before issued_at", rotation(t, artefactAt, []keyJSON{key2}, signer{name: "bundle-revoked"}), ErrKeyRevoked, "signature_invalid"},
		{"signed by a pinned key of another purpose", rotation(t, artefactAt, []keyJSON{key2}, signer{name: "audit-1"}), ErrWrongPurpose, "signature_invalid"},
		{"new key set with a key of another purpose", rotation(t, artefactAt, []keyJSON{key1, orgEdKey("audit-2", "audit")}, signer{name: "bundle-1"}), ErrWrongPurpose, "signature_invalid"},
		{"new key set that is not valid", rotation(t, artefactAt, many, signer{name: "bundle-1"}), ErrKeySet, "schema_invalid"},
		{"new key set without issued_at", rotation(t, "", []keyJSON{key1, key2}, signer{name: "bundle-1"}), ErrNoTimestamp, "schema_invalid"},
		{"envelope of another payload type", bundleEnv, ErrPayloadType, "schema_invalid"},
		{"no envelope", nil, ErrNoSignatures, "schema_invalid"},
	} {
		next, err := VerifyRotation(pinned, tc.env)
		if next != nil || !errors.Is(err, tc.want) || Rejection(err) != tc.rejection {
			t.Errorf("%s: key set %v, error %v, rejection %q; want no key set, %v and %q", tc.name, next, err, Rejection(err), tc.want, tc.rejection)
			continue
		}
		t.Logf("%s: rejected with %s: %v", tc.name, Rejection(err), err)
	}
	if next, err := VerifyRotation(nil, rotation(t, artefactAt, []keyJSON{key1}, signer{name: "bundle-1"})); next != nil || !errors.Is(err, ErrKeySet) {
		t.Errorf("no pinned key set: key set %v, error %v; want ErrKeySet", next, err)
	}
	if Rejection(nil) != "" {
		t.Errorf("Rejection(nil) = %q, want empty", Rejection(nil))
	}
}

// FuzzVerifyRotation: LoadKeySet, VerifyRotation and Accept do not panic on any key set or envelope text, an error
// comes with no key set, payload or key id and has a rejection value, an accepted rotation lists bundle keys only, and
// an accepted payload is the signed one, under a key that checkAccepted allows. The seeds hold bundles signed by a
// revoked, an expired and a feed key, so an Accept that ignores one of these fails on the seeds. Minimising an input
// can take the whole fuzzing time; -fuzzminimizetime 10x bounds it.
func FuzzVerifyRotation(f *testing.F) {
	key1, key2 := orgEdKey("bundle-1", "bundle"), orgEdKey("bundle-2", "bundle")
	pinnedText, err := json.Marshal(keySetJSON{Schema: "secruna.keyset/v1", Keys: []keyJSON{key1}})
	if err != nil {
		f.Fatal(err)
	}
	payload, err := canon.Marshal(feedSetJSON{Schema: "secruna.keyset/v1", IssuedAt: artefactAt, Keys: []keyJSON{key1, key2}})
	if err != nil {
		f.Fatal(err)
	}
	sig := ed25519.Sign(orgKey("bundle-1"), refPAE(KeySetPayloadType, payload))
	envText, err := json.Marshal(envJSON{PayloadType: KeySetPayloadType, Payload: b64(payload), Signatures: []sigJSON{{KeyID: "test-bundle-1", Sig: b64(sig)}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pinnedText, envText)
	f.Add(payload, envText)
	f.Add(pinnedText, payload)
	bundle, err := canon.Marshal(map[string]any{"schema": "secruna.bundle/v1", "created_at": artefactAt})
	if err != nil {
		f.Fatal(err)
	}
	bundleSig := ed25519.Sign(orgKey("bundle-1"), refPAE(bundleType, bundle))
	bundleText, err := json.Marshal(envJSON{PayloadType: bundleType, Payload: b64(bundle), Signatures: []sigJSON{{KeyID: "test-bundle-1", Sig: b64(bundleSig)}}})
	if err != nil {
		f.Fatal(err)
	}
	for _, k := range []keyJSON{
		key1,
		withTimes(key1, "", revokedAt),
		withTimes(key1, "2026-06-30T23:59:59.999Z", ""),
		orgEdKey("bundle-1", "feed"),
	} {
		text, err := json.Marshal(keySetJSON{Schema: "secruna.keyset/v1", Keys: []keyJSON{k}})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(text, bundleText)
	}
	f.Fuzz(func(t *testing.T, keySetText, envelopeText []byte) {
		pinned, err := LoadKeySet(keySetText)
		if (pinned == nil) == (err == nil) {
			t.Fatalf("LoadKeySet: key set %v with error %v", pinned, err)
		}
		env, err := ParseEnvelope(envelopeText)
		if err != nil {
			return
		}
		next, err := VerifyRotation(pinned, env)
		if (next == nil) == (err == nil) || (err != nil && Rejection(err) == "") {
			t.Fatalf("VerifyRotation: key set %v with error %v", next, err)
		}
		if next != nil {
			for _, k := range next.keys {
				if k.purpose != PurposeBundle {
					t.Fatalf("accepted rotation lists a key of purpose %s", k.purpose)
				}
			}
		}
		body, kid, err := Accept(env, pinned)
		if err != nil {
			if body != nil || kid != "" || Rejection(err) == "" {
				t.Fatalf("Accept: payload %d bytes and key %q with error %v", len(body), kid, err)
			}
			return
		}
		checkAccepted(t, pinned, env, body, kid)
	})
}

// checkAccepted fails when Accept took an envelope that the rules of conventions §5.2 refuse: the payload is not the
// signed one, or the key is not in the key set, has another purpose than the payload type, or is not valid or is
// revoked at the timestamp of the payload.
func checkAccepted(t *testing.T, ks *KeySet, env *Envelope, body []byte, kid string) {
	t.Helper()
	k := ks.find(kid)
	if k == nil || !bytes.Equal(body, env.payload) {
		t.Fatalf("accepted %d bytes under key %q, which is not the signed payload under a key of the key set", len(body), kid)
	}
	members := map[string]struct {
		purpose Purpose
		member  string
	}{
		bundleType: {PurposeBundle, "created_at"},
		"application/vnd.secruna.membership.v1+json":         {PurposeBundle, "issued_at"},
		"application/vnd.secruna.licence.v1+json":            {PurposeLicence, "issued_at"},
		"application/vnd.secruna.checkpoint.v1+json":         {PurposeAudit, "created_at"},
		"application/vnd.secruna.audit-export.v1+json":       {PurposeAudit, "created_at"},
		"application/vnd.secruna.evidence-manifest.v1+json":  {PurposeAudit, "generated_at"},
		"application/vnd.secruna.deletion-statement.v1+json": {PurposeAudit, "completed_at"},
	}
	want, ok := members[env.payloadType]
	if !ok || k.purpose != want.purpose {
		t.Fatalf("accepted payload type %q under a key of purpose %s", env.payloadType, k.purpose)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("accepted payload: %v", err)
	}
	text, _ := doc[want.member].(string)
	at, err := time.Parse(time.RFC3339, text)
	if err != nil || at.Before(k.notBefore) || at.After(k.notAfter) || (k.revoked && !at.Before(k.revokedAt)) {
		t.Fatalf("accepted a payload of %q under a key that is not valid or is revoked then", text)
	}
}

// Revocation in the pinned set must not be undone by a signer's backdated issued_at.
func TestRotationRejectsBackdatedRevokedSigner(t *testing.T) {
	t.Parallel()
	old := withTimes(orgEdKey("old", "bundle"), "", revokedAt)
	live := orgEdKey("live", "bundle")
	pinned := loadSet(t, old, live)
	for _, at := range []string{issuedAt, revokedAt, artefactAt} {
		env := rotation(t, at, []keyJSON{live}, signer{name: "old"})
		next, err := VerifyRotation(pinned, env)
		if next != nil || !errors.Is(err, ErrKeyRevoked) {
			t.Errorf("issued_at %s: set %v, error %v", at, next, err)
		}
		env = rotation(t, at, []keyJSON{live}, signer{name: "old"}, signer{name: "live"})
		if next, err := VerifyRotation(pinned, env); next == nil || err != nil {
			t.Errorf("live cosigner: %v", err)
		}
	}
	// Rotation verification must not mutate the pinned set's historical validity.
	env := multiSigned(t, bundleType, timestamped(t, "bundle", "created_at", issuedAt), signer{name: "old"})
	if _, _, err := Accept(env, pinned); err != nil {
		t.Fatalf("historical bundle: %v", err)
	}
}

// A rotation may narrow a pinned key, never widen it: a replayed older key set must not extend not_after, move
// not_before back, or lift or postpone revoked_at of a pinned key, whatever key id the new set gives it.
func TestRotationRejectsWideningOfPinnedKeys(t *testing.T) {
	t.Parallel()
	key1 := withTimes(orgEdKey("bundle-1", "bundle"), "2026-12-31T23:59:59.999Z", "")
	revoked := withTimes(orgEdKey("bundle-revoked", "bundle"), "", revokedAt)
	pinned := loadSet(t, key1, revoked)
	renamed := revoked
	renamed.Kid, renamed.RevokedAt = "test-bundle-renamed", ""
	earlier := key1
	earlier.NotBefore = "2025-01-01T00:00:00.000Z"
	for _, tc := range []struct {
		name string
		keys []keyJSON
	}{
		{"not_after extended", []keyJSON{orgEdKey("bundle-1", "bundle"), revoked}},
		{"not_before moved back", []keyJSON{earlier, revoked}},
		{"revocation lifted", []keyJSON{key1, orgEdKey("bundle-revoked", "bundle")}},
		{"revocation postponed", []keyJSON{key1, withTimes(revoked, "", "2026-07-01T00:00:00.000Z")}},
		{"revoked key under another key id", []keyJSON{key1, renamed}},
	} {
		next, err := VerifyRotation(pinned, rotation(t, artefactAt, tc.keys, signer{name: "bundle-1"}))
		if next != nil || !errors.Is(err, ErrRotationWidens) || Rejection(err) != "signature_invalid" {
			t.Errorf("%s: key set %v, error %v; want ErrRotationWidens", tc.name, next, err)
		}
	}
	narrowed := []keyJSON{
		withTimes(key1, "2026-12-30T23:59:59.999Z", ""),
		withTimes(revoked, "", "2026-05-01T00:00:00.000Z"),
		orgEdKey("bundle-2", "bundle"),
	}
	if next, err := VerifyRotation(pinned, rotation(t, artefactAt, narrowed, signer{name: "bundle-1"})); next == nil || err != nil {
		t.Errorf("narrowed and extended by a new key: %v, want accepted", err)
	}
}

// TestRejectionOfUnknownKeyBesideMalformedSignature: "unknown_key" tells a device to refresh its key set, so it is
// given only when no signature names a key of the key set. A signature that names one and is not well-formed gives
// "signature_invalid", in either order of the signatures.
func TestRejectionOfUnknownKeyBesideMalformedSignature(t *testing.T) {
	t.Parallel()
	key1 := orgEdKey("bundle-1", "bundle")
	pinned := loadSet(t, key1)
	for _, signers := range [][]signer{
		{{name: "bundle-9"}, {name: "bundle-1"}},
		{{name: "bundle-1"}, {name: "bundle-9"}},
	} {
		env := rotation(t, artefactAt, []keyJSON{key1}, signers...)
		for i, s := range env.signatures {
			if s.keyID == "test-bundle-1" {
				env.signatures[i].sig = s.sig[:len(s.sig)-1]
			}
		}
		next, err := VerifyRotation(pinned, env)
		if next != nil || !errors.Is(err, ErrUnknownKey) || !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("signers %v: key set %v, error %v; want ErrUnknownKey and ErrMalformedSignature", signers, next, err)
		}
		if got := Rejection(err); got != "signature_invalid" {
			t.Errorf("signers %v: rejection %q, want signature_invalid", signers, got)
		}
	}
}
