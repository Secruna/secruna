// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
)

type ed25519Signer struct {
	kid     string
	private ed25519.PrivateKey
}

// NewEd25519Signer constructs the file-key signer of policy-language C.4.
// The caller's storage adapter loads the raw 64-byte Ed25519 private key (seed
// followed by public key) and controls file permissions and custody. The signer
// checks the key's consistency and owns a copy; it does no file I/O.
func NewEd25519Signer(kid string, privateKey []byte) (Signer, error) {
	if !validKeyID(kid) || len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrKeySet
	}
	derived := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived, privateKey) != 1 {
		return nil, ErrKeySet
	}
	return &ed25519Signer{kid: kid, private: bytes.Clone(privateKey)}, nil
}

func (s *ed25519Signer) KeyID() string     { return s.kid }
func (s *ed25519Signer) Algorithm() string { return algEd25519 }
func (s *ed25519Signer) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sign: canceled: %w", err)
	}
	if len(message) > MaxEnvelopeBytes+256 {
		return nil, ErrTooLarge
	}
	return ed25519.Sign(s.private, message), nil
}
