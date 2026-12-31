// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/secruna/secruna/pkg/canon"
)

// Signer signs bytes with one key (policy-language C.4). Sign receives the
// complete PAE message: ed25519 signs it directly; ecdsa-p256-sha256 hashes it
// once with SHA-256 and signs that digest, returning ASN.1 DER. A KMS adapter
// uses ECDSA_SHA_256 and MessageType:DIGEST. Metadata must remain stable.
// Implementations must respect cancellation and return no signature on error.
//
// The port names no public key, so Seal checks only the form of a signature, not
// that it verifies. An implementation whose key is held elsewhere (KMS, HSM) must
// verify each signature under the public key of KeyID before it returns it;
// otherwise a wrong key is found only by the first verifier. NewEd25519Signer
// checks its key once, when it is constructed.
type Signer interface {
	KeyID() string
	Algorithm() string
	Sign(context.Context, []byte) ([]byte, error)
}

// Seal canonicalises a JSON object with a non-empty schema member and
// signs its PAE, returning serialized DSSE JSON (conventions 5.1). The caller
// validates the document's schema and supplies a trusted Signer. This does not
// expose an Envelope's unverified payload. Input and output are bounded by
// MaxEnvelopeBytes; canonicalisation enforces its own depth limit.
func Seal(ctx context.Context, signer Signer, payloadType string, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sign: canceled: %w", err)
	}
	if signer == nil {
		return nil, ErrUnknownKey
	}
	kid, alg := signer.KeyID(), signer.Algorithm()
	if !validKeyID(kid) {
		return nil, ErrUnknownKey
	}
	if alg != algEd25519 && alg != algP256 {
		return nil, ErrUnsupportedAlgorithm
	}
	if _, member := purposeOf(payloadType); member == "" && payloadType != KeySetPayloadType {
		return nil, ErrPayloadType
	}
	if len(payload) > MaxEnvelopeBytes {
		return nil, ErrTooLarge
	}
	canonical, err := canon.Transform(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var doc map[string]json.RawMessage
	var schemaName string
	if json.Unmarshal(canonical, &doc) != nil || json.Unmarshal(doc["schema"], &schemaName) != nil || schemaName == "" {
		return nil, ErrMalformed
	}
	sig, err := signer.Sign(ctx, PAE(payloadType, canonical))
	if err != nil {
		return nil, fmt.Errorf("sign: signer failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sign: canceled: %w", err)
	}
	if (alg == algEd25519 && len(sig) != 64) || (alg == algP256 && (len(sig) < 8 || len(sig) > 72)) {
		return nil, ErrSignatureMismatch
	}
	wire := struct {
		PayloadType string              `json:"payloadType"`
		Payload     string              `json:"payload"`
		Signatures  []map[string]string `json:"signatures"`
	}{payloadType, base64.StdEncoding.EncodeToString(canonical), []map[string]string{{"keyid": kid, "sig": base64.StdEncoding.EncodeToString(sig)}}}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return nil, ErrTooLarge
	}
	return raw, nil
}

func validKeyID(kid string) bool {
	if len(kid) == 0 || len(kid) > maxKeyIDLen {
		return false
	}
	for _, c := range kid {
		if c != '-' && c != '_' && c != '.' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
