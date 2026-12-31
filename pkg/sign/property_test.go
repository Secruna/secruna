// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
)

// digestSigner models KMS MessageType:DIGEST: hash exactly once, then sign.
// RFC 6979 makes test signatures deterministic without production randomness.
type digestSigner struct{ key *ecdsa.PrivateKey }

func (s digestSigner) KeyID() string     { return "test-digest" }
func (s digestSigner) Algorithm() string { return algP256 }
func (s digestSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	return s.key.Sign(nil, digest[:], crypto.SHA256)
}

func signingCases(t *testing.T) []struct {
	signer Signer
	public []byte
} {
	t.Helper()
	private := testKey("secruna-public-test-ed25519-fixture")
	ed, err := NewEd25519Signer("test-file", private)
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("secruna-public-test-p256-fixture"))
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return []struct {
		signer Signer
		public []byte
	}{{ed, private[32:]}, {digestSigner{ec}, der}}
}

func TestPayloadMutationProperty(t *testing.T) {
	state := sha256.Sum256([]byte("secruna-public-test-property-seed"))
	for _, c := range signingCases(t) {
		t.Run(c.signer.Algorithm(), func(t *testing.T) {
			ks := &KeySet{keys: []key{{
				id: c.signer.KeyID(), alg: c.signer.Algorithm(), purpose: PurposeBundle, public: c.public,
				notBefore: mustTime(t, notBefore), notAfter: mustTime(t, notAfter),
			}}}
			for range 64 {
				state = sha256.Sum256(state[:])
				payload := make([]byte, 1+int(state[0])*32)
				for i := 0; i < len(payload); i += len(state) {
					state = sha256.Sum256(state[:])
					copy(payload[i:], state[:])
				}
				const typ = "application/vnd.secruna.bundle.v1+json"
				sig, err := c.signer.Sign(t.Context(), PAE(typ, payload))
				if err != nil {
					t.Fatal(err)
				}
				env := &Envelope{payloadType: typ, payload: payload, signatures: []signature{{keyID: c.signer.KeyID(), sig: sig}}}
				// Verify, not Accept: Accept reads the time from a canonical JSON payload, and
				// these payloads are random bytes; the cryptographic check is the same.
				if _, _, err := Verify(env, ks, PurposeBundle, mustTime(t, signedAt)); err != nil {
					t.Fatal(err)
				}
				// Any byte value, not only one bit: delta is in 1..255.
				index, delta := int(state[0])%len(payload), 1+state[2]%255
				payload[index] ^= delta
				assertRejected(t, env, ks, ErrSignatureMismatch)
				payload[index] ^= delta
				// Every position of the type, each with a sample-dependent byte change. Verify refuses the
				// unknown type before any cryptography, so the signature is also checked over the changed type.
				for i := range len(typ) {
					mutated := []byte(typ)
					mutated[i] ^= 1 + state[(3+i)%len(state)]%255
					env.payloadType = string(mutated)
					assertRejected(t, env, ks, ErrPayloadType)
					if ks.keys[0].verifies(PAE(env.payloadType, payload), sig) {
						t.Fatalf("signature verifies over changed type %q", env.payloadType)
					}
				}
				// The lengths are signed too: one byte more, one byte less, or one byte moved across the
				// boundary between type and payload changes the message.
				for _, m := range []struct {
					typ     string
					payload []byte
				}{
					{typ, append(bytes.Clone(payload), state[4])},
					{typ, payload[:len(payload)-1]},
					{typ, payload[1:]},
					{typ + string(state[5:6]), payload},
					{typ[:len(typ)-1], payload},
					{typ + string(payload[:1]), payload[1:]},
					{typ[:len(typ)-1], append([]byte(typ[len(typ)-1:]), payload...)},
				} {
					if ks.keys[0].verifies(PAE(m.typ, m.payload), sig) {
						t.Fatalf("signature verifies over type %q with %d payload bytes; signed %q with %d", m.typ, len(m.payload), typ, len(payload))
					}
				}
				// Another valid bundle-purpose type reaches the signature check and fails there.
				env.payloadType = "application/vnd.secruna.membership.v1+json"
				assertRejected(t, env, ks, ErrSignatureMismatch)
			}
		})
	}
}

// assertRejected checks that Verify releases nothing and rejects for the expected reason.
func assertRejected(t *testing.T, env *Envelope, ks *KeySet, want error) {
	t.Helper()
	payload, kid, err := Verify(env, ks, PurposeBundle, mustTime(t, signedAt))
	if payload != nil || kid != "" || !errors.Is(err, want) {
		t.Fatalf("mutation: got %v, want %v", err, want)
	}
}
