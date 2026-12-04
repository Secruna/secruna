// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"errors"
	"fmt"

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
// structure of C.5 check 6: every sha256 matches its content, every document a stage names exists, and the last
// stage is "all" (ErrInvalid). The policy text of the documents is not validated here.
func BuildBundle(b *Bundle) ([]byte, error) {
	if b == nil {
		return nil, ErrInvalid
	}
	if len(b.Documents) > MaxDocuments || len(b.Rollout) > MaxStages {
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

// BuildMembership returns the canonical payload of m after validating it against membership-v1.
func BuildMembership(m *Membership) ([]byte, error) {
	if m == nil {
		return nil, ErrInvalid
	}
	return build(m, membershipSchemaName)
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

// checkStructure performs the bundle checks beyond the schema (C.2 limits, C.5 check 6) on a bundle that
// matches the schema, and returns the rejection value of the first failure or "".
func checkStructure(b *Bundle) Rejection {
	if len(b.Documents) > MaxDocuments || len(b.Rollout) > MaxStages {
		return TooLarge
	}
	ids := make(map[string]bool, len(b.Documents))
	for _, d := range b.Documents {
		if len(d.Content) > MaxDocumentBytes {
			return TooLarge
		}
		ids[d.ID] = true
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
		if !ids[s.OrgPolicy] {
			return SchemaInvalid
		}
		for _, doc := range s.Overlays {
			if !ids[doc] {
				return SchemaInvalid
			}
		}
	}
	return ""
}
