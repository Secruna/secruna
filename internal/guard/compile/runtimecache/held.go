// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/policy"
)

// maxHeld bounds a staged file (heldPath): a bundle payload is at most 1 MiB and its documents are stored as
// base64 here.
const maxHeld = 4 << 20

// Held is the stage a device selects from its held bundle (policy-language C.5.1), given by the caller that
// verified the bundle and the membership against the pinned key set (secruna sync): the digests of the two
// verified documents (Membership is "" when none is held), the bundle version, the stage mode, and the
// organisation document followed by the overlays of the device's teams. This package checks no signature: it
// links no cryptography beyond SHA-256, because it is on the import graph of the hook (guard-runtime §2.1).
type Held struct {
	Bundle     string         `json:"bundle"`
	Membership string         `json:"membership"`
	Version    int            `json:"bundle_version"`
	Mode       policy.Mode    `json:"mode"`
	Docs       []policy.Input `json:"documents"`
}

// heldRef is the member "held" of index.json: the digests of the verified bundle and membership, which are
// inputs of the cache key (§2.3 step 1), and the SHA-256 of the staged file (heldPath), which holds the Held that
// was recorded with them.
type heldRef struct {
	FileSHA256 string `json:"file_sha256"`
	Bundle     string `json:"bundle"`
	Membership string `json:"membership"`
}

func (r *heldRef) valid() bool {
	return validDigest(r.FileSHA256) && validDigest(r.Bundle) && (r.Membership == "" || validDigest(r.Membership))
}

// sameHeld reports whether two index reads name the same held stage (both nil: no bundle held).
func sameHeld(a, b *heldRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (h *Held) valid() bool {
	ok := h.Version > 0 && (h.Mode == policy.ModeEnforce || h.Mode == policy.ModeObserve) && validDigest(h.Bundle) && (h.Membership == "" || validDigest(h.Membership)) && len(h.Docs) > 0 && h.Docs[0].Layer == policy.LayerOrg
	for _, d := range h.Docs[min(1, len(h.Docs)):] {
		ok = ok && d.Layer == policy.LayerTeam
	}
	return ok
}

// heldPath is the staged file of a recorded SHA-256. The digest is part of the name, so writing a new stage never
// touches the file the index still names: replacing the index is the one step that switches stages.
func (c *Cache) heldPath(sum string) string {
	return filepath.Join(c.Home, "state", "compiled", "held-"+strings.TrimPrefix(sum, "sha256:")+".json")
}

// removeStale deletes the staged files that ref does not name: the previous stage, one left by an interrupted
// sync, and held.json, the fixed name of earlier versions. A file that stays is never read, so an error is ignored.
func (c *Cache) removeStale(ref *heldRef) {
	dir := filepath.Join(c.Home, "state", "compiled")
	files, _ := os.ReadDir(dir)
	for _, file := range files {
		path := filepath.Join(dir, file.Name())
		if strings.HasPrefix(file.Name(), "held") && (ref == nil || path != c.heldPath(ref.FileSHA256)) {
			_ = os.Remove(path)
		}
	}
}

// heldRecorded returns the reference of the index, or ErrPolicyInvalid when the index has none although the
// device holds a bundle: the organisation layer was not recorded by a sync (or the index was rebuilt), and the
// local layers alone must not decide. The next secruna sync records it.
func (c *Cache) heldRecorded(idx cacheIndex) (*heldRef, error) {
	if idx.Held != nil {
		return idx.Held, nil
	}
	if _, err := os.Lstat(filepath.Join(c.Home, "control", "bundle.dsse.json")); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrPolicyInvalid
	}
	return nil, nil
}

// readHeld returns the Held that ref names: the content of its staged file, only when its SHA-256 is the one the
// index recorded. A stage recorded by an earlier version is in held.json until the next sync. Anything else is
// ErrPolicyInvalid; the caller then has no policy.
func (c *Cache) readHeld(ctx context.Context, ref *heldRef) (*Held, error) {
	if ref == nil {
		return nil, nil
	}
	data, present, err := readBounded(ctx, c.heldPath(ref.FileSHA256), maxHeld)
	if err == nil && !present {
		data, present, err = readBounded(ctx, filepath.Join(c.Home, "state", "compiled", "held.json"), maxHeld)
	}
	if err != nil {
		return nil, err
	}
	var h Held
	if !present || policy.Digest(data) != ref.FileSHA256 || json.Unmarshal(data, &h) != nil || !h.valid() ||
		h.Bundle != ref.Bundle || h.Membership != ref.Membership {
		return nil, ErrPolicyInvalid
	}
	return &h, nil
}

// Staged returns the stage that the index records for the hook, for a caller that reports what the hook decides
// by; nil when the device holds no bundle. A corrupt index, a held bundle that no sync recorded and a staged
// file that is missing or changed are errors. It takes no lock and writes nothing; Home is the only field it uses.
func (c *Cache) Staged(ctx context.Context) (*Held, error) {
	if !filepath.IsAbs(c.Home) {
		return nil, ErrInput
	}
	idx, corrupt, err := c.loadIndex(ctx)
	if err != nil || corrupt {
		return nil, ErrCache
	}
	ref, err := c.heldRecorded(idx)
	if err != nil {
		return nil, err
	}
	return c.readHeld(ctx, ref)
}

// Precompile records held, the verified stage of the held bundle (nil: the device holds no bundle), as the
// organisation layers of every later Lookup, and compiles the effective policy of every repository context of
// last_good, as secruna sync does after it verified the held documents (guard-runtime §14.4 step 5), so that the
// next hook call in such a context is a cache hit. A context whose policy does not compile is left to the hook,
// which reports it and keeps a last good policy only from the same held stage. Lookup records a digest of each
// context's root; the root of a context whose digest is that of a trusted root (TrustedRoots) is read for the
// repository layer. Other contexts compile without it, as the hook does for an untrusted repository, and legacy
// contexts known only by remote are refreshed when the hook next sees their root. Emit is not used.
func (c *Cache) Precompile(ctx context.Context, held *Held) error {
	if c.Now == nil || c.Builtin == nil || c.Builtin.Layer != policy.LayerBuiltin || !filepath.IsAbs(c.Home) || c.Version == "" ||
		held != nil && !held.valid() {
		return ErrInput
	}
	dir := filepath.Join(c.Home, "state", "compiled")
	if _, err := os.Stat(filepath.Join(dir, "index.json")); held == nil && err != nil {
		_, heldErr := c.heldRecorded(cacheIndex{})
		return heldErr // no bundle and no contexts: nothing is created
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fileError(err)
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(dir, ".lock"), c.LockOptions)
	if err != nil {
		return ErrCache
	}
	defer func() { _ = lock.Release() }()
	idx, _, err := c.loadIndex(ctx) // a corrupt index starts again empty, as in Lookup
	if err != nil {
		return err
	}
	if held == nil {
		if ref, err := c.heldRecorded(idx); err != nil || ref != nil {
			return ErrPolicyInvalid
		}
	}
	idx.Held = nil
	if held != nil {
		data, err := json.Marshal(held)
		if err != nil || len(data) > maxHeld {
			return ErrInput
		}
		idx.Held = &heldRef{FileSHA256: policy.Digest(data), Bundle: held.Bundle, Membership: held.Membership}
		if err := atomicWrite(ctx, c.heldPath(idx.Held.FileSHA256), data); err != nil {
			return err
		}
	}
	if err := c.saveIndex(ctx, idx, ""); err != nil {
		return err
	}
	c.removeStale(idx.Held)
	trusted := map[contextRef]string{}
	if c.TrustedRoots != nil {
		for _, root := range c.TrustedRoots(ctx) {
			if filepath.IsAbs(root) {
				trusted[refOf(Repository{Root: root})] = root
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(idx.LastGood)) {
		repo := Repository{Remote: key}
		if root, local := strings.CutPrefix(key, "<local>:"); local {
			repo = Repository{Root: root}
		} else if ref, recorded := idx.Contexts[key]; recorded {
			repo.Root = trusted[ref]
		}
		in, err := c.inputs(ctx, repo, idx.Held)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(idx.Entries, func(e cacheEntry) bool {
			if e.InputsDigest != in.digest || !e.matchesHeld(idx.Held) {
				return false
			}
			compiled, err := c.loadPolicy(ctx, e) // an unreadable entry, or one for another protected set, is a miss in Lookup
			return err == nil && c.guardCurrent(compiled)
		}) {
			continue
		}
		in.held = held
		compiled, err := c.effective(in)
		if err != nil {
			continue
		}
		if err := c.store(ctx, &idx, compiled, in.digest, key); err != nil {
			return err
		}
	}
	return nil
}
