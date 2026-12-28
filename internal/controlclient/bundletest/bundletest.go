// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundletest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// The organisation, the device and the pinned key of the vectors.
const (
	OrgID     = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"
	DeviceID  = "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	PinnedKID = OrgID + "-bundle-7"
)

// Vector is one line of the bundle verification vectors.
type Vector struct {
	ID           string          `json:"id"`
	KeySet       json.RawMessage `json:"keyset"`
	Envelope     json.RawMessage `json:"envelope"`
	ExpectedType string          `json:"expected_type"`
	Padding      int             `json:"envelope_padding"`
	Held         *bundle.Bundle  `json:"held"`
	Now          string          `json:"now"`
	Expect       struct {
		Rejection string `json:"rejection"`
	} `json:"expect"`
}

// Vectors returns the vectors by id. root is the module root relative to the package under test.
func Vectors(t testing.TB, root string) map[string]Vector {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "testdata", "conformance", "bundle-verify.jsonl")) //nolint:gosec // G304: a fixed fixture below the module root that the test names.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]Vector{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var v Vector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if v.ID != "" {
			out[v.ID] = v
		}
	}
	if err := sc.Err(); err != nil || len(out) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	return out
}

// Key is the conformance key of kid: its seed is the SHA-256 of a public label.
func Key(kid string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("secruna-bundle-conformance-vector-key " + kid))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Seal signs v with the key of kid. A []byte is the payload itself; any other value is marshalled canonically.
func Seal(t testing.TB, kid, payloadType string, v any) []byte {
	t.Helper()
	payload, ok := v.([]byte)
	if !ok {
		var err error
		if payload, err = canon.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	signer, err := sign.NewEd25519Signer(kid, Key(kid))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.Seal(t.Context(), signer, payloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return env
}
