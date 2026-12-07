// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import "errors"

// Accept returns the payload of the envelope and the id of the key that signed it, when the key set passes
// CheckRelease and a signature verifies under a key whose purpose is the one that signs the payload type
// (conventions §5.2: bundle and membership documents by bundle, checkpoints, exports, evidence manifests and
// deletion statements by audit, the feed and release digest lists by feed, licences by licence), valid at the
// timestamp in the canonical signed payload and not revoked then. The timestamp field is created_at for bundles,
// checkpoints and audit exports, issued_at for membership and licences, published_at for feeds and release digest
// lists, generated_at for evidence manifests, and completed_at for deletion statements. Callers cannot substitute a different time. One accepted signature
// suffices; the first in envelope order names the key. A key set
// envelope is not accepted here: VerifyRotation and CertifyFeedKeys verify those. In every other case Accept
// returns no payload, no key id and an error (Verify lists the reason of every signature).
func Accept(env *Envelope, ks *KeySet) (payload []byte, keyID string, err error) {
	if err := CheckRelease(ks); err != nil {
		return nil, "", err
	}
	if env == nil {
		return nil, "", ErrNoSignatures
	}
	purpose, member := purposeOf(env.payloadType)
	if member == "" {
		return nil, "", ErrPayloadType
	}
	payload, keyID, _, err = accept(env, ks, env.payloadType, purpose, member)
	return payload, keyID, err
}

// purposeOf binds each supported type to its signing purpose and schema timestamp field.
// Key-set envelopes use VerifyRotation or CertifyFeedKeys instead.
func purposeOf(payloadType string) (Purpose, string) {
	switch payloadType {
	case "application/vnd.secruna.bundle.v1+json":
		return PurposeBundle, "created_at"
	case "application/vnd.secruna.membership.v1+json":
		return PurposeBundle, "issued_at"
	case FeedPayloadType, ReleaseDigestsPayloadType:
		return PurposeFeed, "published_at"
	case "application/vnd.secruna.licence.v1+json":
		return PurposeLicence, "issued_at"
	case "application/vnd.secruna.checkpoint.v1+json", "application/vnd.secruna.audit-export.v1+json":
		return PurposeAudit, "created_at"
	case "application/vnd.secruna.evidence-manifest.v1+json":
		return PurposeAudit, "generated_at"
	case "application/vnd.secruna.deletion-statement.v1+json":
		return PurposeAudit, "completed_at"
	}
	return "", ""
}

// Rejection returns the rejection value of policy-language C.5 for an error of Accept or VerifyRotation:
// "unknown_key" when no signature names a key of the key set, "too_large", "schema_invalid" for an envelope or a
// key set that does not parse or validate, and "signature_invalid" for every other error. It returns "" for nil.
func Rejection(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrWrongPurpose), errors.Is(err, ErrKeyNotValid), errors.Is(err, ErrKeyRevoked),
		errors.Is(err, ErrUnsupportedAlgorithm), errors.Is(err, ErrSignedWithoutPAE),
		errors.Is(err, ErrSignatureMismatch), errors.Is(err, ErrTestKey):
		return "signature_invalid"
	case errors.Is(err, ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrBase64), errors.Is(err, ErrNoSignatures),
		errors.Is(err, ErrKeySet), errors.Is(err, ErrPayloadType), errors.Is(err, ErrNoTimestamp):
		return "schema_invalid"
	}
	return "signature_invalid"
}
