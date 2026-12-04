// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"testing"
)

// The reverse direction and live Python P-256 vectors run in tools/signcheck,
// keeping subprocess imports outside pkg/sign (tech-stack R3).
func TestCrossImplementation(t *testing.T) {
	const dir = "../../docs/examples/bundle/"
	ks, err := LoadKeySet(readFile(t, dir+"test-keyset.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bundle.dsse.json", "membership.dsse.json", "bundle.tampered.dsse.json"} {
		t.Run(name, func(t *testing.T) {
			payload, kid, err := open(readFile(t, dir+name), ks, PurposeBundle, mustTime(t, signedAt))
			if name == "bundle.tampered.dsse.json" {
				if Rejection(err) != "signature_invalid" || payload != nil || kid != "" {
					t.Fatalf("tampered: %v", err)
				}
				t.Log("signature_invalid")
			} else if err != nil || len(payload) == 0 || kid == "" {
				t.Fatalf("reference rejected: %v", err)
			}
		})
	}
}
