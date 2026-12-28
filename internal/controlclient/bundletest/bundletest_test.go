// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundletest

import (
	"testing"

	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// TestSealVerifies: a document sealed with the pinned key verifies against the key set of the vectors, and the same
// document sealed with another key does not.
func TestSealVerifies(t *testing.T) {
	v := Vectors(t, "../../..")["BV-01"]
	keys, err := sign.LoadKeySet(v.KeySet)
	if err != nil {
		t.Fatal(err)
	}
	accept := func(envelope []byte) ([]byte, error) {
		env, err := sign.ParseEnvelope(envelope)
		if err != nil {
			t.Fatal(err)
		}
		payload, _, err := sign.Accept(env, keys)
		return payload, err
	}
	payload, err := accept(v.Envelope)
	if err != nil {
		t.Fatalf("the vector BV-01: %v", err)
	}
	if got, err := accept(Seal(t, PinnedKID, bundle.BundlePayloadType, payload)); err != nil || string(got) != string(payload) {
		t.Fatalf("sealed with the pinned key: %v", err)
	}
	if _, err := accept(Seal(t, OrgID+"-bundle-9", bundle.BundlePayloadType, payload)); err == nil {
		t.Fatal("sealed with a key outside the key set: accepted")
	}
}
