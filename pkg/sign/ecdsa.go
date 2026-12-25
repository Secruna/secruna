// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
)

// verifyP256 repeats the strict SPKI validation of ParseKeySet, so that it accepts
// nothing under a key that did not pass it. No x509 import: it brings network packages into pkg.
func verifyP256(public, message, sig []byte) bool {
	if !isP256PublicKey(public) {
		return false
	}
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(public, &spki); err != nil {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), spki.PublicKey.Bytes)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.VerifyASN1(key, digest[:], sig)
}
