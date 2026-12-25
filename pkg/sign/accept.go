// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Accept returns the payload of the envelope and the id of the key that signed it, when the key set passes
// CheckRelease and a signature verifies under a key whose purpose is the one that signs the payload type
// (conventions §5.2: bundle and membership documents by bundle, checkpoints, exports, evidence manifests and
// deletion statements by audit, licences by licence), valid at the timestamp in the canonical signed payload and
// not revoked then, and the payload names the schema of its type (secruna.<kind>/v1). The timestamp field is
// created_at for bundles, checkpoints and audit exports, issued_at for membership and licences, generated_at for
// evidence manifests, and completed_at for deletion statements. Callers cannot substitute a different time. One
// accepted signature suffices; the first in envelope order names the key. A key set envelope is not accepted here:
// VerifyRotation and CertifyFeedKeys verify those. Neither are the feed and release digest lists: their keys must
// be certified by a feed-root key (ADR 0022), so only FeedKeys verifies them. In every other case Accept returns no
// payload, no key id and an error (Verify lists the reason of every signature).
func Accept(env *Envelope, ks *KeySet) (payload []byte, keyID string, err error) {
	if err := CheckRelease(ks); err != nil {
		return nil, "", err
	}
	if env == nil {
		return nil, "", ErrNoSignatures
	}
	purpose, member := purposeOf(env.payloadType)
	schemaName := acceptedSchema(env.payloadType)
	if member == "" || schemaName == "" {
		return nil, "", ErrPayloadType
	}
	payload, keyID, _, err = accept(env, ks, env.payloadType, purpose, member)
	if err != nil {
		return nil, "", err
	}
	// The payload is verified and canonical (stamp), so no member occurs twice. A map finds the member by its exact
	// name; a struct field would also match "Schema" or another name that folds to schema.
	var (
		doc  map[string]json.RawMessage
		text string
	)
	if json.Unmarshal(payload, &doc) != nil || json.Unmarshal(doc["schema"], &text) != nil || text != schemaName {
		return nil, "", fmt.Errorf("%w: the payload does not name the schema %s", ErrPayloadType, schemaName)
	}
	return payload, keyID, nil
}

// purposeOf binds each supported type to its signing purpose and schema timestamp field (Seal signs these types).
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

// acceptedSchema returns the schema that the payload of a type that Accept takes names, application/vnd.secruna.
// <kind>.v1+json carrying secruna.<kind>/v1, and "" for the feed and release digest types (FeedKeys verifies them
// under certified keys) and every type that purposeOf does not know.
func acceptedSchema(payloadType string) string {
	if _, member := purposeOf(payloadType); member == "" || payloadType == FeedPayloadType || payloadType == ReleaseDigestsPayloadType {
		return ""
	}
	kind := strings.TrimSuffix(strings.TrimPrefix(payloadType, "application/vnd.secruna."), ".v1+json")
	return "secruna." + kind + "/v1"
}

// Rejection returns the rejection value of policy-language C.5 for an error of Accept or VerifyRotation:
// "unknown_key" when no signature names a key of the key set (one that does and fails gives "signature_invalid", also
// beside signatures of unknown keys), "too_large", "schema_invalid" for an envelope or a
// key set that does not parse or validate, and "signature_invalid" for every other error. It returns "" for nil.
func Rejection(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrWrongPurpose), errors.Is(err, ErrKeyNotValid), errors.Is(err, ErrKeyRevoked),
		errors.Is(err, ErrUnsupportedAlgorithm), errors.Is(err, ErrSignedWithoutPAE),
		errors.Is(err, ErrMalformedSignature), errors.Is(err, ErrSignatureMismatch), errors.Is(err, ErrTestKey):
		return "signature_invalid"
	case errors.Is(err, ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrBase64), errors.Is(err, ErrNoSignatures),
		errors.Is(err, ErrKeySet), errors.Is(err, ErrPayloadType), errors.Is(err, ErrNoTimestamp):
		return "schema_invalid"
	}
	return "signature_invalid"
}
