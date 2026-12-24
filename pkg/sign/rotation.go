// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"errors"
	"fmt"
)

// ErrRotationWidens is the error of a new key set that lists a key of the pinned key set (the same public key)
// with a later not_after, an earlier not_before, or without or with a later revoked_at. A rotation only narrows
// pinned keys, so that a replayed older key set cannot undo a revocation or an end of validity.
var ErrRotationWidens = errors.New("sign: rotation widens the validity of a pinned key")

// VerifyRotation returns the new key set that env announces (policy-language C.7, ADR 0012 decision 5) when
// the pinned key set passes CheckRelease; env has the payload type KeySetPayloadType; its payload is the RFC 8785
// form of a key set with issued_at; a signature verifies under a key of pinned with the purpose bundle, the purpose
// that signs key-set rotations (conventions §5.2), valid at issued_at and not revoked in pinned at all (the signer
// writes issued_at, so a revoked key cannot sign by backdating it); the payload is a valid key set (LoadKeySet) whose
// keys all have the purpose bundle and none widens a key of pinned (ErrRotationWidens); and the new key set passes
// CheckRelease. In every other case it returns no key set and an error: a rotation signed by a key that pinned does
// not list wraps ErrUnknownKey (Rejection gives "unknown_key"). The caller replaces the pinned key set only with the
// result, after it has checked that org_id of the new key set is its own organisation: a KeySet carries no org_id, so
// VerifyRotation cannot compare it. The new key set may leave out the signing key; that only narrows what is accepted.
func VerifyRotation(pinned *KeySet, env *Envelope) (*KeySet, error) {
	if err := CheckRelease(pinned); err != nil {
		return nil, err
	}
	// Leave out the signatures of revoked pinned keys without changing env; a valid co-signature still counts.
	active := env
	var revoked error
	if env != nil {
		without := *env
		without.signatures = nil
		for _, s := range env.signatures {
			if k := pinned.find(s.keyID); k != nil && k.revoked {
				revoked = ErrKeyRevoked
			} else {
				without.signatures = append(without.signatures, s)
			}
		}
		active = &without
	}
	payload, _, _, err := accept(active, pinned, KeySetPayloadType, PurposeBundle, "issued_at")
	if err != nil {
		if revoked != nil {
			err = errors.Join(err, revoked)
		}
		return nil, err
	}
	next, err := LoadKeySet(payload)
	if err != nil {
		return nil, err
	}
	for i, k := range next.keys {
		if k.purpose != PurposeBundle {
			return nil, fmt.Errorf("%w: key %d of the new key set is not a bundle key", ErrWrongPurpose, i)
		}
		if widens(pinned, k) {
			return nil, fmt.Errorf("%w: key %d of the new key set", ErrRotationWidens, i)
		}
	}
	if err := CheckRelease(next); err != nil {
		return nil, err
	}
	return next, nil
}

// widens reports whether pinned lists the public key of k with a narrower validity than k has: a later not_before,
// an earlier not_after, or a revocation that k lacks or has later.
func widens(pinned *KeySet, k key) bool {
	for _, p := range pinned.keys {
		if !bytes.Equal(p.public, k.public) {
			continue
		}
		if k.notBefore.Before(p.notBefore) || k.notAfter.After(p.notAfter) ||
			(p.revoked && (!k.revoked || k.revokedAt.After(p.revokedAt))) {
			return true
		}
	}
	return false
}
