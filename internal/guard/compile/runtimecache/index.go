// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

// Limits of index.json. The writer stays far below maxIndexBytes: a key takes at most six times its length in JSON,
// so the contexts need less than 400 KiB beside the one of the lookup, and the reported digests about 20 KiB.
const (
	maxIndexBytes   = 1 << 20
	maxContextBytes = 64 << 10 // keys and digests of the contexts, before JSON escaping
	maxReported     = 256
)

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

// cacheIndex is index.json. "entries" and "last_good" are the shared format; the other members are optional, so an
// index without them is valid: no context root recorded, no bundle held, no invalid input reported yet.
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
	if errors.Is(err, errTooLarge) {
		return empty, true, nil // no index of this package: rebuilt like a corrupt one
	}
	if err != nil {
		return empty, false, err
	}
	if !present {
		return empty, false, nil
	}
	var idx cacheIndex
	if json.Unmarshal(data, &idx) != nil || idx.LastGood == nil || len(idx.Entries) > 64 || idx.Held != nil && !idx.Held.valid() {
		return empty, true, nil
	}
	if idx.Contexts == nil {
		idx.Contexts = map[string]contextRef{}
	}
	if idx.Reported == nil {
		idx.Reported = map[string]bool{}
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

// saveIndex writes the index within its limits; keep is the context key of the lookup ("" for none).
func (c *Cache) saveIndex(ctx context.Context, idx cacheIndex, keep string) error {
	idx.bound(keep)
	data, err := json.Marshal(idx)
	if err != nil || len(data) > maxIndexBytes {
		return ErrCache
	}
	return atomicWrite(ctx, filepath.Join(c.Home, "state", "compiled", "index.json"), data)
}

// report records an invalid input as logged. A full set starts again, so that an old input may be logged once more
// but the set never grows without limit.
func (idx *cacheIndex) report(digest string) {
	if len(idx.Reported) >= maxReported {
		clear(idx.Reported)
	}
	idx.Reported[digest] = true
}

// bound drops contexts without a last good policy, and then the contexts beyond maxContextBytes: those of the least
// recently used policies first, by key within one policy. The context keep stays. A dropped context is recorded again
// by its next valid lookup; until then it has no fallback, and an invalid policy there is refused.
func (idx *cacheIndex) bound(keep string) {
	if len(idx.Reported) > maxReported {
		clear(idx.Reported)
	}
	maps.DeleteFunc(idx.Contexts, func(key string, _ contextRef) bool { return idx.LastGood[key] == "" })
	used := map[string]int{}
	for i, e := range idx.Entries {
		used[e.PolicyHash] = i
	}
	rank := func(key string) int {
		if key == keep {
			return len(idx.Entries)
		}
		return used[idx.LastGood[key]]
	}
	keys := slices.SortedFunc(maps.Keys(idx.LastGood), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(b), rank(a)), cmp.Compare(a, b))
	})
	size := 0
	for i, key := range keys {
		size += 2*len(key) + 200 // the key and a digest, in last_good and in contexts
		if i > 0 && size > maxContextBytes {
			delete(idx.LastGood, key)
			delete(idx.Contexts, key)
		}
	}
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
