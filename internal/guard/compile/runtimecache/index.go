// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

const maxIndexBytes = 1 << 20

type cacheEntry struct {
	HeldSHA256   string `json:"held_sha256,omitempty"`
	InputsDigest string `json:"inputs_digest"`
	PolicyHash   string `json:"policy_hash"`
	FileSHA256   string `json:"file_sha256"`
	CompiledAt   string `json:"compiled_at"`
}

// matchesHeld refuses legacy or local-only entries when an organisation stage is held.
func (e cacheEntry) matchesHeld(ref *heldRef) bool {
	if ref == nil {
		return e.HeldSHA256 == ""
	}
	return e.HeldSHA256 == ref.FileSHA256
}

// contextRef is a member of "contexts" in index.json: the SHA-256 of the repository root the hook last decided
// in under the context key. The root itself is never stored: a working directory may hold a secret-shaped part,
// and no file under SECRUNA_HOME may hold one (guard-runtime §22 row "Redaction", NFR-3.8). Precompile takes the
// root from the trusted roots (Cache.TrustedRoots), the only roots that change the inputs of a context.
type contextRef struct {
	RootSHA256 string `json:"root_sha256"`
}

func refOf(repo Repository) contextRef {
	return contextRef{RootSHA256: policy.Digest([]byte(filepath.Clean(repo.Root)))}
}

type cacheIndex struct {
	Contexts map[string]contextRef `json:"contexts,omitempty"`
	Held     *heldRef              `json:"held,omitempty"`
	Entries  []cacheEntry          `json:"entries"` // oldest access first; no wall-clock ties
	LastGood map[string]string     `json:"last_good"`
	Reported map[string]bool       `json:"reported"` // invalid inputs already logged, across processes
}

func validDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hex) == 64 && strings.Trim(hex, "0123456789abcdef") == ""
}

func (c *Cache) loadIndex(ctx context.Context) (cacheIndex, bool, error) {
	empty := cacheIndex{Entries: []cacheEntry{}, LastGood: map[string]string{}, Reported: map[string]bool{}, Contexts: map[string]contextRef{}}
	data, present, err := readBounded(ctx, filepath.Join(c.Home, "state", "compiled", "index.json"), maxIndexBytes)
	if err != nil {
		return empty, false, err
	}
	if !present {
		return empty, false, nil
	}
	var idx cacheIndex
	if json.Unmarshal(data, &idx) != nil || idx.LastGood == nil || idx.Reported == nil || len(idx.Entries) > 64 || idx.Held != nil && !idx.Held.valid() {
		return empty, true, nil
	}
	if idx.Contexts == nil {
		idx.Contexts = map[string]contextRef{}
	}
	for key, ref := range idx.Contexts {
		root, local := strings.CutPrefix(key, "<local>:")
		if !validDigest(ref.RootSHA256) || local && refOf(Repository{Root: root}) != ref {
			return empty, true, nil
		}
	}
	seen := map[string]bool{}
	for _, e := range idx.Entries {
		if e.HeldSHA256 != "" && !validDigest(e.HeldSHA256) {
			return empty, true, nil
		}
		if !validDigest(e.InputsDigest) || !validDigest(e.PolicyHash) || !validDigest(e.FileSHA256) || seen[e.InputsDigest] {
			return empty, true, nil
		}
		seen[e.InputsDigest] = true
	}
	for _, hash := range idx.LastGood {
		if !slices.ContainsFunc(idx.Entries, func(e cacheEntry) bool { return e.PolicyHash == hash }) {
			return empty, true, nil
		}
	}
	for digest, reported := range idx.Reported {
		if !validDigest(digest) || !reported {
			return empty, true, nil
		}
	}
	return idx, false, nil
}

func (c *Cache) saveIndex(ctx context.Context, idx cacheIndex) error {
	data, err := json.Marshal(idx)
	if err != nil || len(data) > maxIndexBytes {
		return ErrCache
	}
	return atomicWrite(ctx, filepath.Join(c.Home, "state", "compiled", "index.json"), data)
}

func (idx *cacheIndex) insert(entry cacheEntry, key string) []string {
	idx.Entries = slices.DeleteFunc(idx.Entries, func(e cacheEntry) bool { return e.InputsDigest == entry.InputsDigest })
	// Different remotes or binary versions can share one policy_hash and filename.
	// Update every reference after replacing that file, so they share its checksum.
	for i := range idx.Entries {
		if idx.Entries[i].PolicyHash == entry.PolicyHash {
			idx.Entries[i].FileSHA256 = entry.FileSHA256
			idx.Entries[i].CompiledAt = entry.CompiledAt
		}
	}
	idx.Entries = append(idx.Entries, entry)
	idx.LastGood[key] = entry.PolicyHash
	var removed []string
	if len(idx.Entries) > 64 {
		old := idx.Entries[0]
		idx.Entries = idx.Entries[1:]
		if !slices.ContainsFunc(idx.Entries, func(e cacheEntry) bool { return e.PolicyHash == old.PolicyHash }) {
			removed = append(removed, old.PolicyHash)
			for context, hash := range idx.LastGood {
				if hash == old.PolicyHash {
					delete(idx.LastGood, context)
					delete(idx.Contexts, context)
				}
			}
		}
	}
	return removed
}
