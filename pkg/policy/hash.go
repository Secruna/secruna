// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
)

// Engine holds the versions of the data of the binary that decide together with the policy
// documents: the built-in rule set, the classification table and the secret pattern table
// (A.10 rule 4). They are part of policy_hash, so that a decision is attributable to one
// exact rule set. Every number is at least 1.
type Engine struct {
	BuiltinRules   int `json:"builtin_rules"`
	ClassifyTable  int `json:"classify_table"`
	SecretPatterns int `json:"secret_patterns"`
}

// HashLayer is one document of the effective policy as policy_hash reads it (C.6).
type HashLayer struct {
	Layer     Layer  `json:"layer"`     // org, system, team, repo or user
	Qualifier string `json:"qualifier"` // the qualifier of its rule ids: org, team:<name>, …
	SHA256    string `json:"sha256"`    // Digest of the document text
	Mode      Mode   `json:"mode"`      // the effective mode of the document
}

// Digest is the SHA-256 of a document text in the form of the hash input: sha256:<hex>.
func Digest(text []byte) string {
	sum := sha256.Sum256(text)

	return "sha256:" + hex.EncodeToString(sum[:])
}

// isDigest reports whether s has the form of Digest.
func isDigest(s string) bool {
	digits, ok := strings.CutPrefix(s, "sha256:")

	return ok && len(digits) == sha256.Size*2 && strings.Trim(digits, "0123456789abcdef") == ""
}

// Hash computes policy_hash (C.6): "sha256:" and the hexadecimal SHA-256 of the RFC
// 8785 form of { "v": 1, "engine": …, "layers": [ … ] }. layers are the documents below
// builtin in the order of C.6; the built-in rules are covered by their engine number. The
// hash depends on nothing else, so two devices with the same documents and the same binary
// data report the same value on every operating system (NFR-0.10). An engine number below 1
// or a layer without a known layer, a qualifier, a digest and a mode has no hash.
func Hash(engine Engine, layers []HashLayer) (string, error) {
	if min(engine.BuiltinRules, engine.ClassifyTable, engine.SecretPatterns) < 1 {
		return "", fmt.Errorf("%w: an engine version of the hash input is missing", ErrCompiled)
	}

	for _, l := range layers {
		if rank(l.Layer) < 1 || l.Qualifier == "" || !isDigest(l.SHA256) || l.Mode != ModeEnforce && l.Mode != ModeObserve {
			return "", fmt.Errorf("%w: a layer of the hash input lacks its layer, qualifier, digest or mode", ErrCompiled)
		}
	}

	input := struct {
		V      int         `json:"v"`
		Engine Engine      `json:"engine"`
		Layers []HashLayer `json:"layers"`
	}{V: 1, Engine: engine, Layers: append([]HashLayer{}, layers...)}

	text, err := canon.Marshal(input)
	if err != nil {
		return "", fmt.Errorf("%w: hash input: %w", ErrCompiled, err)
	}

	return Digest(text), nil
}
