// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"errors"
	"fmt"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// Limits of policy-language C.2.
const (
	MaxDocuments     = 64
	MaxStages        = 16
	MaxDocumentBytes = 256 << 10
	MaxPayloadBytes  = 1 << 20
)

// Names of the embedded schemas in pkg/schema.
const (
	bundleSchemaName     = "bundle-v1"
	membershipSchemaName = "membership-v1"
	keySetSchemaName     = "keyset-v1"
)

// Errors of the Build functions. None carries a value of the document.
var (
	ErrTooLarge = errors.New("bundle: document exceeds a limit of policy-language.md C.2")
	ErrInvalid  = errors.New("bundle: document is not valid")
)

// BuildBundle returns the RFC 8785 canonical payload of b, ready for signing, after checking the limits of
// C.2 (64 documents, 16 stages, 256 KiB per document, 1 MiB payload; ErrTooLarge), the schema bundle-v1 and the
// structure of C.5 check 6: every sha256 matches its content, document ids are unique, every document a stage
// names exists and is of the right kind (org_policy an org document, an overlay the team document of its team),
// and the last stage is "all" (ErrInvalid). The policy text of the documents is not validated here.
func BuildBundle(b *Bundle) ([]byte, error) {
	if b == nil {
		return nil, ErrInvalid
	}
	if !countsWithinLimits(len(b.Documents), len(b.Rollout)) {
		return nil, ErrTooLarge
	}
	payload, err := build(b, bundleSchemaName)
	if err != nil {
		return nil, err
	}
	if rej := checkStructure(b); rej == TooLarge {
		return nil, ErrTooLarge
	} else if rej != "" {
		return nil, ErrInvalid
	}
	return payload, nil
}

// BuildMembership returns the canonical payload of m after validating it against membership-v1 and checking that
// valid_until is after issued_at (C.3; ErrInvalid).
func BuildMembership(m *Membership) ([]byte, error) {
	if m == nil {
		return nil, ErrInvalid
	}
	payload, err := build(m, membershipSchemaName)
	if err != nil {
		return nil, err
	}
	if _, ok := validUntil(m); !ok {
		return nil, fmt.Errorf("%w: valid_until is not after issued_at", ErrInvalid)
	}
	return payload, nil
}

// validUntil returns the end of the validity of m, and false when issued_at or valid_until is not a time or
// valid_until is not after issued_at.
func validUntil(m *Membership) (time.Time, bool) {
	issued, errIssued := time.Parse(timeLayout, m.IssuedAt)
	until, errUntil := time.Parse(timeLayout, m.ValidUntil)
	if errIssued != nil || errUntil != nil || !until.After(issued) {
		return time.Time{}, false
	}
	return until, true
}

// BuildKeySet returns the canonical payload of k after validating it against keyset-v1.
func BuildKeySet(k *KeySet) ([]byte, error) {
	if k == nil {
		return nil, ErrInvalid
	}
	return build(k, keySetSchemaName)
}

func build(v any, schemaName string) ([]byte, error) {
	payload, err := canon.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: not canonical JSON", ErrInvalid)
	}
	if len(payload) > MaxPayloadBytes {
		return nil, ErrTooLarge
	}
	if schema.Validate(schemaName, payload) != nil {
		return nil, fmt.Errorf("%w: does not match the schema %s", ErrInvalid, schemaName)
	}
	return payload, nil
}

// countsWithinLimits reports whether documents and stages are within the counts of C.2. The schema bounds them
// too; BuildBundle and Verify check them first so that a count above the limit is too large, not invalid.
func countsWithinLimits(documents, stages int) bool {
	return documents <= MaxDocuments && stages <= MaxStages
}

// checkStructure performs the bundle checks beyond the schema (C.2 document size, C.5 check 6) on a bundle that
// matches the schema and is within the counts of C.2, and returns the rejection value of the first failure or "".
// Document ids are unique; a stage's org_policy is an org document and each overlay the team document of the
// team it is listed under.
func checkStructure(b *Bundle) Rejection {
	docs := make(map[string]Document, len(b.Documents))
	for _, d := range b.Documents {
		if len(d.Content) > MaxDocumentBytes {
			return TooLarge
		}
		if _, repeated := docs[d.ID]; repeated {
			return SchemaInvalid
		}
		docs[d.ID] = d
	}
	for _, d := range b.Documents {
		if policy.Digest([]byte(d.Content)) != d.SHA256 {
			return HashMismatch
		}
	}
	if len(b.Rollout) == 0 || !b.Rollout[len(b.Rollout)-1].Teams.All {
		return SchemaInvalid
	}
	for _, s := range b.Rollout {
		if d, ok := docs[s.OrgPolicy]; !ok || d.Kind != "org" {
			return SchemaInvalid
		}
		for team, id := range s.Overlays {
			if d, ok := docs[id]; !ok || d.Kind != "team" || d.TeamID != team {
				return SchemaInvalid
			}
		}
	}
	return ""
}
