// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
)

func TestP256RejectsInvalidEncodingAndHash(t *testing.T) {
	c := signingCases(t)[1]
	message := PAE(feedType, []byte(`{"schema":"secruna.feed/v1"}`))
	sig, err := c.signer.Sign(t.Context(), message)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyP256(c.public, message, sig) {
		t.Fatal("positive P-256 control failed")
	}
	var pair struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &pair); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	pair.R.FillBytes(raw[:32])
	pair.S.FillBytes(raw[32:])
	digest := sha256.Sum256(message)
	twice := sha256.Sum256(digest[:])
	double, err := c.signer.(digestSigner).key.Sign(nil, twice[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, {}, raw, append(bytes.Clone(sig), 0), double, {0x30, 0x00}} {
		if verifyP256(c.public, message, invalid) {
			t.Fatal("invalid signature accepted")
		}
	}
	for _, public := range [][]byte{nil, make([]byte, 32), append(bytes.Clone(c.public), 0)} {
		if verifyP256(public, message, sig) {
			t.Fatal("invalid public key accepted")
		}
	}
}

func TestSignatureDispatchFailsClosed(t *testing.T) {
	for _, c := range signingCases(t) {
		k := key{
			id: c.signer.KeyID(), alg: c.signer.Algorithm(), purpose: PurposeFeed, public: c.public,
			notBefore: mustTime(t, notBefore), notAfter: mustTime(t, notAfter),
		}
		payload := []byte(`{"schema":"secruna.feed/v1"}`)
		sig, err := c.signer.Sign(t.Context(), payload)
		if err != nil {
			t.Fatal(err)
		}
		env := &Envelope{payloadType: feedType, payload: payload, signatures: []signature{{keyID: k.id, sig: sig}}}
		ks := &KeySet{keys: []key{k}}
		if got, kid, err := Verify(env, ks, PurposeFeed, mustTime(t, signedAt)); !errors.Is(err, ErrSignedWithoutPAE) || got != nil || kid != "" {
			t.Fatal("bare payload signature accepted")
		}
		ks.keys[0].alg = "unknown"
		if got, kid, err := Verify(env, ks, PurposeFeed, mustTime(t, signedAt)); !errors.Is(err, ErrUnsupportedAlgorithm) || got != nil || kid != "" {
			t.Fatal("unknown algorithm accepted")
		}
	}
}
