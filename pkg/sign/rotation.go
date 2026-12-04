// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import "fmt"

// VerifyRotation returns the new key set that env announces (policy-language C.7, ADR 0012 decision 5) when
// the pinned key set passes CheckRelease; env has the payload type KeySetPayloadType; its payload is the RFC 8785
// form of a key set with issued_at; a signature verifies under a key of pinned with the purpose bundle, the purpose
// that signs key-set rotations (conventions §5.2), valid at issued_at and not revoked then; the payload is a
// valid key set (LoadKeySet) whose keys all have the purpose bundle; and the new key set passes CheckRelease. In
// every other case it returns no key set and an error: a rotation signed by a key that pinned does not list wraps
// ErrUnknownKey (Rejection gives "unknown_key"). The caller replaces the pinned key set only with the result.
func VerifyRotation(pinned *KeySet, env *Envelope) (*KeySet, error) {
	if err := CheckRelease(pinned); err != nil {
		return nil, err
	}
	payload, _, _, err := accept(env, pinned, KeySetPayloadType, PurposeBundle, "issued_at")
	if err != nil {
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
	}
	if err := CheckRelease(next); err != nil {
		return nil, err
	}
	return next, nil
}
