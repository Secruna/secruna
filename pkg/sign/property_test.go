// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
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
				index := int(state[0]) % len(payload)
				payload[index] ^= 1
				assertRejected(t, env, ks)
				payload[index] ^= 1
				mutated := []byte(typ)
				mutated[int(state[1])%len(mutated)] ^= 1
				env.payloadType = string(mutated)
				assertRejected(t, env, ks)
				// Another valid bundle-purpose type must fail cryptographically too.
				env.payloadType = "application/vnd.secruna.membership.v1+json"
				assertRejected(t, env, ks)
			}
		})
	}
}

func assertRejected(t *testing.T, env *Envelope, ks *KeySet) {
	t.Helper()
	if payload, kid, err := Verify(env, ks, PurposeBundle, mustTime(t, signedAt)); err == nil || payload != nil || kid != "" {
		t.Fatal("mutation released a payload")
	}
}
