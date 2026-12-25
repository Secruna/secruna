// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
)

// The reverse direction and live Python P-256 vectors run in tools/signcheck,
// keeping subprocess imports outside pkg/sign (tech-stack R3).
func TestCrossImplementation(t *testing.T) {
	const dir = "../../docs/examples/bundle/"
	ks, err := LoadKeySet(readFile(t, bundleExampleKeySet))
	if err != nil {
		t.Fatal(err)
	}
	// document is the JSON source of an accepted envelope; "" marks an envelope that is rejected.
	for _, tc := range []struct{ envelope, document string }{
		{"bundle.dsse.json", "bundle.json"},
		{"membership.dsse.json", "membership.json"},
		{"bundle.tampered.dsse.json", ""},
	} {
		t.Run(tc.envelope, func(t *testing.T) {
			payload, kid, err := open(readFile(t, dir+tc.envelope), ks, PurposeBundle, mustTime(t, signedAt))
			if tc.document == "" {
				if Rejection(err) != "signature_invalid" || payload != nil || kid != "" {
					t.Fatalf("tampered: %v", err)
				}
				t.Log("signature_invalid")
				return
			}
			if err != nil {
				t.Fatalf("reference rejected: %v", err)
			}
			if kid != bundleExampleKeyID {
				t.Errorf("key id %q, want %q", kid, bundleExampleKeyID)
			}
			want, err := canon.Transform(readFile(t, dir+tc.document))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, want) {
				t.Errorf("the verified payload is not the canonical form of %s", tc.document)
			}
		})
	}
}
