// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSeal(t *testing.T) {
	for _, c := range signingCases(t) {
		t.Run(c.signer.Algorithm(), func(t *testing.T) {
			raw, err := Seal(t.Context(), c.signer, feedType, []byte(`{ "schema": "secruna.feed/v1", "a": 1 }`))
			if err != nil {
				t.Fatal(err)
			}
			ks := &KeySet{keys: []key{{
				id: c.signer.KeyID(), alg: c.signer.Algorithm(), purpose: PurposeFeed, public: c.public,
				notBefore: mustTime(t, notBefore), notAfter: mustTime(t, notAfter),
			}}}
			payload, _, err := open(raw, ks, PurposeFeed, mustTime(t, signedAt))
			if err != nil || string(payload) != `{"a":1,"schema":"secruna.feed/v1"}` {
				t.Fatalf("canonical envelope: %v", err)
			}
			again, err := Seal(t.Context(), c.signer, feedType, payload)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("non-deterministic envelope")
			}
		})
	}
}

func TestSigningFailsClosed(t *testing.T) {
	s := signingCases(t)[0].signer
	for _, payload := range []string{"", "null", "{}", `{"schema":1}`, `{"schema":""}`, `{"schema":"x","schema":"x"}`, strings.Repeat("[", 513) + strings.Repeat("]", 513), strings.Repeat(" ", MaxEnvelopeBytes+1)} {
		if raw, err := Seal(t.Context(), s, feedType, []byte(payload)); err == nil || raw != nil {
			t.Fatal("invalid payload signed")
		}
	}
	for _, typ := range []string{"", "unknown", string([]byte{255})} {
		if raw, err := Seal(t.Context(), s, typ, []byte(`{"schema":"x"}`)); err == nil || raw != nil {
			t.Fatal("invalid type signed")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if raw, err := Seal(ctx, s, feedType, []byte(`{"schema":"x"}`)); !errors.Is(err, context.Canceled) || raw != nil {
		t.Fatal("cancellation ignored")
	}
	if raw, err := Seal(t.Context(), nil, feedType, []byte(`{"schema":"x"}`)); err == nil || raw != nil {
		t.Fatal("nil signer accepted")
	}
	for _, raw := range [][]byte{nil, make([]byte, 63), make([]byte, 65), make([]byte, 64)} {
		if signer, err := NewEd25519Signer("test", raw); err == nil || signer != nil {
			t.Fatal("invalid key accepted")
		}
	}
	raw := testKey("secruna-public-test-file-fixture")
	s, err := NewEd25519Signer("test", raw)
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Sign(t.Context(), []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	after, err := s.Sign(t.Context(), []byte("message"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("key aliases input")
	}
}

// Every verification entry point delegates to the same algorithm dispatch.
func TestBothAlgorithmsAcrossVerificationEntries(t *testing.T) {
	for _, c := range signingCases(t) {
		t.Run(c.signer.Algorithm(), func(t *testing.T) {
			key := keyJSON{Kid: c.signer.KeyID(), Alg: c.signer.Algorithm(), Purpose: "feed", PublicKey: b64(c.public), NotBefore: notBefore, NotAfter: notAfter}
			fk := mustFeedKeys(t, key)
			raw, err := Seal(t.Context(), c.signer, FeedPayloadType, []byte(`{"schema":"secruna.feed/v1","published_at":"2026-11-22T12:00:00.000Z"}`))
			if err != nil {
				t.Fatal(err)
			}
			env, err := ParseEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := fk.Verify(env); err != nil {
				t.Fatal(err)
			}
			if _, _, err := fk.Check(env); err != nil {
				t.Fatal(err)
			}
			key.Purpose = "feed-root"
			root, err := ParseKeySet(setText(t, key))
			if err != nil {
				t.Fatal(err)
			}
			next := setDoc(t, issuedAt, edKey(feedKeyID, "feed", feedKey()))
			raw, err = Seal(t.Context(), c.signer, KeySetPayloadType, next)
			if err != nil {
				t.Fatal(err)
			}
			env, err = ParseEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CertifyFeedKeys(root, env); err != nil {
				t.Fatal(err)
			}
			key.Purpose = "bundle"
			pinned, err := LoadKeySet(setText(t, key))
			if err != nil {
				t.Fatal(err)
			}
			next = setDoc(t, issuedAt, orgEdKey("bundle-next", "bundle"))
			raw, err = Seal(t.Context(), c.signer, KeySetPayloadType, next)
			if err != nil {
				t.Fatal(err)
			}
			env, err = ParseEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyRotation(pinned, env); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func FuzzSeal(f *testing.F) {
	for _, raw := range []string{`{"schema":"secruna.bundle/v1"}`, "null", `{"schema":"x","schema":"y"}`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxEnvelopeBytes {
			return
		}
		for _, c := range signingCases(t) {
			wire, err := Seal(t.Context(), c.signer, feedType, raw)
			if err != nil {
				if wire != nil {
					t.Fatal("output on error")
				}
				continue
			}
			env, err := ParseEnvelope(wire)
			if err != nil {
				t.Fatal(err)
			}
			if len(env.payload) == 0 || len(env.signatures) != 1 {
				t.Fatal("empty signed output")
			}
			// What Seal signs verifies, and a one-byte change of it does not; the input chooses the byte.
			k, sig := key{alg: c.signer.Algorithm(), public: c.public}, env.signatures[0].sig
			if !k.verifies(PAE(feedType, env.payload), sig) {
				t.Fatal("sealed envelope does not verify")
			}
			at := sha256.Sum256(raw)
			env.payload[uint64(binary.BigEndian.Uint32(at[:4]))%uint64(len(env.payload))] ^= 1 + at[4]%255
			if k.verifies(PAE(feedType, env.payload), sig) {
				t.Fatal("changed payload verifies")
			}
		}
	})
}

func setDoc(t *testing.T, issued string, keys ...keyJSON) []byte {
	t.Helper()
	raw, err := json.Marshal(feedSetJSON{Schema: "secruna.keyset/v1", IssuedAt: issued, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type faultySigner struct {
	Signer
	algorithm string
	result    []byte
	failure   error
}

func (s faultySigner) Algorithm() string                            { return s.algorithm }
func (s faultySigner) Sign(context.Context, []byte) ([]byte, error) { return s.result, s.failure }

func TestSealSignerFailure(t *testing.T) {
	failure := errors.New("test signer unavailable")
	for _, tc := range []struct {
		alg           string
		result        []byte
		failure, want error
	}{
		{algEd25519, nil, failure, failure},
		{algEd25519, nil, nil, ErrSignatureMismatch},
		{algP256, nil, nil, ErrSignatureMismatch},
		{"unknown", nil, nil, ErrUnsupportedAlgorithm},
	} {
		s := faultySigner{signingCases(t)[0].signer, tc.alg, tc.result, tc.failure}
		raw, err := Seal(t.Context(), s, feedType, []byte(`{"schema":"secruna.feed/v1"}`))
		if raw != nil || !errors.Is(err, tc.want) {
			t.Fatalf("fault returned %d bytes, %v; want %v", len(raw), err, tc.want)
		}
	}
	for _, kid := range []string{"", "bad id", strings.Repeat("x", 97), "ä"} {
		if s, err := NewEd25519Signer(kid, testKey("secruna-public-test-file-fixture")); s != nil || err == nil {
			t.Fatal("invalid kid accepted")
		}
	}
}
