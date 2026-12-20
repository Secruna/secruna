// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// Errors never contain source bytes, repository identities or filesystem paths.
var (
	ErrInput         = errors.New("compile: local input could not be read")
	ErrCache         = errors.New("compile: cache operation failed")
	ErrPolicyInvalid = errors.New("compile: policy invalid; no usable last good policy")
)

// ErrorEvent is the allow-listed payload delivered to the caller's event writer.
type ErrorEvent struct {
	Type, Code, InputsDigest string
}

// Cache resolves the policy inputs of the device and maintains guard-runtime §2.3's cache. The inputs are the
// local files and the bundle and membership digests staged by sync after verification (held.go).
// Cache hits read only those digests; misses read the staged documents with their recorded checksum.
// Configuration is immutable during Lookup. Home and SystemPath are resolved by
// the caller; an empty SystemPath means no system file on this device.
// Builtin and Engine come from the binary, and Version must change when they do.
// Now, Emit and Builtin are required. Emit must durably append before returning.
// The returned policy is session-independent; the caller binds it before evaluation.
type Cache struct {
	Home, SystemPath, Version string
	Engine                    policy.Engine
	Builtin                   *policy.Document
	Now                       func() time.Time
	Trusted                   func(context.Context, Repository, string) (bool, error)
	Emit                      func(context.Context, ErrorEvent) error
	Downgrades                func(policy.LayerClassify) ([]string, error)
	// TrustedRoots lists the roots of the trusted repositories, for Precompile (nil: none): index.json keeps
	// only a digest of each context's root, and Precompile reads the repository layer of the trusted root with
	// that digest.
	TrustedRoots func(context.Context) []string
	LockOptions  fslock.Options
}

// LookupResult distinguishes a hit, compilation, corruption recovery and fallback.
// InputsDigest is the current input set, including when Policy is last good.
type LookupResult struct {
	Policy        *policy.Compiled
	InputsDigest  string
	Hit, LastGood bool
	FailureKind   string
}

// Lookup resolves sources with a lock-free warm hit, locking misses and index changes (§2.3).
// A failed read, write, event append or fallback returns an error and no policy.
func (c *Cache) Lookup(ctx context.Context, repo Repository) (result LookupResult, err error) {
	if c.Now == nil || c.Emit == nil || c.Builtin == nil || c.Builtin.Layer != policy.LayerBuiltin ||
		!filepath.IsAbs(c.Home) || !filepath.IsAbs(repo.Root) || c.Version == "" || len(c.Version) > 256 || len(repo.Remote) > 4096 {
		return result, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("%w: %w", ErrInput, err)
	}
	// The held reference of the index is an input of the cache key (held.go), so the lock-free read of the index
	// comes first; a failed or corrupt read only means no warm hit, and the locked path decides.
	warm, corrupt, idxErr := c.loadIndex(ctx)
	var warmRef *heldRef
	warmOK := idxErr == nil && !corrupt
	if warmOK {
		var heldErr error
		warmRef, heldErr = c.heldRecorded(warm)
		warmOK = heldErr == nil
	}
	in, err := c.inputs(ctx, repo, warmRef)
	if err != nil {
		return result, err
	}
	result.InputsDigest = in.digest
	if key := contextKey(repo); warmOK && len(warm.Entries) > 0 {
		// A warm hit changes nothing in the index: the entry is the most recent, it was compiled from the same
		// held stage, it is last_good of this context and the digest of the context's root is already recorded.
		entry := warm.Entries[len(warm.Entries)-1]
		if entry.InputsDigest == in.digest && entry.matchesHeld(warmRef) && warm.LastGood[key] == entry.PolicyHash &&
			warm.Contexts[key] == refOf(repo) {
			if compiled, err := c.loadPolicy(ctx, entry); err == nil && c.guardCurrent(compiled) {
				compiled.InputsDigest = in.digest
				result.Policy, result.Hit = compiled, true
				return result, nil
			}
		}
	}
	dir := filepath.Join(c.Home, "state", "compiled")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return result, fileError(err)
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(dir, ".lock"), c.LockOptions)
	if err != nil {
		return result, ErrCache
	}
	defer func() {
		if releaseErr := lock.Release(); releaseErr != nil {
			result.Policy = nil
			err = ErrCache
		}
	}()
	idx, corrupt, err := c.loadIndex(ctx)
	if err != nil {
		return result, err
	}
	ref, err := c.heldRecorded(idx)
	if err != nil {
		return result, err
	}
	if !warmOK || !sameHeld(ref, warmRef) { // sync recorded another held stage since the lock-free read
		if in, err = c.inputs(ctx, repo, ref); err != nil {
			return result, err
		}
		result.InputsDigest = in.digest
	}
	if corrupt {
		result.FailureKind = "compiled_cache_corrupt"
	}
	key := contextKey(repo)
	contextChanged := idx.Contexts[key] != refOf(repo)
	idx.Contexts[key] = refOf(repo)
	for i, entry := range idx.Entries {
		if entry.InputsDigest != in.digest || !entry.matchesHeld(ref) {
			continue
		}
		compiled, err := c.loadPolicy(ctx, entry)
		if err != nil {
			result.FailureKind = "compiled_cache_corrupt"
			break
		}
		if !c.guardCurrent(compiled) { // compiled for another protected set: a miss
			continue
		}
		if contextChanged || i != len(idx.Entries)-1 || idx.LastGood[key] != entry.PolicyHash {
			idx.Entries = append(append(idx.Entries[:i:i], idx.Entries[i+1:]...), entry)
			idx.LastGood[key] = entry.PolicyHash
			if err := c.saveIndex(ctx, idx); err != nil {
				return result, err
			}
		}
		compiled.InputsDigest = in.digest
		result.Policy, result.Hit = compiled, true
		return result, nil
	}
	in.held, err = c.readHeld(ctx, ref)
	if err != nil {
		return result, err
	}
	compiled, compileErr := c.effective(in)
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("%w: %w", ErrInput, err)
	}
	if compileErr != nil {
		result.FailureKind = "policy_invalid"
		if !idx.Reported[in.digest] {
			if err := c.Emit(ctx, ErrorEvent{Type: "guard.error", Code: "policy.invalid", InputsDigest: in.digest}); err != nil {
				return result, ErrCache
			}
			idx.Reported[in.digest] = true
			if err := c.saveIndex(ctx, idx); err != nil {
				return result, err
			}
		}
		for _, entry := range idx.Entries {
			if entry.PolicyHash == idx.LastGood[key] && entry.matchesHeld(ref) {
				previous, err := c.loadPolicy(ctx, entry)
				if err != nil {
					return result, ErrPolicyInvalid
				}
				result.Policy, result.LastGood = previous, true
				return result, nil
			}
		}
		return result, ErrPolicyInvalid
	}
	if err := c.store(ctx, &idx, compiled, in.digest, key); err != nil {
		return result, err
	}
	result.Policy = compiled
	return result, nil
}

// store writes a compiled policy and its index entry as the last good policy of the context key, and removes
// the policy files the index evicted.
func (c *Cache) store(ctx context.Context, idx *cacheIndex, compiled *policy.Compiled, digest, key string) error {
	data, err := compiled.Encode()
	if err != nil {
		return ErrCache
	}
	// Refuse oversized or undecodable output before publishing it as last good.
	if _, err := policy.Decode(data); err != nil {
		return ErrCache
	}
	entry := cacheEntry{InputsDigest: digest, PolicyHash: compiled.PolicyHash, FileSHA256: policy.Digest(data), CompiledAt: compiled.CompiledAt}
	if idx.Held != nil {
		entry.HeldSHA256 = idx.Held.FileSHA256
	}
	if err := atomicWrite(ctx, c.policyPath(entry.PolicyHash), data); err != nil {
		return err
	}
	removed := idx.insert(entry, key)
	if err := c.saveIndex(ctx, *idx); err != nil {
		return err
	}
	for _, hash := range removed {
		if err := os.Remove(c.policyPath(hash)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fileError(err)
		}
	}
	return nil
}

// contextKey is the repository context key of last_good (guard-runtime §2.3 step 5).
func contextKey(repo Repository) string {
	if repo.Remote != "" {
		return repo.Remote
	}
	return "<local>:" + filepath.Clean(repo.Root)
}

// LastGood returns the last good compiled policy of the repository context without reading
// the sources or compiling, verified against its index entry, for the failure rule of
// guard-runtime §9.1 rule 1. It takes no lock: the index and the policy files are only
// ever replaced atomically. Home and Version are the only fields it uses.
func (c *Cache) LastGood(ctx context.Context, repo Repository) (*policy.Compiled, error) {
	if !filepath.IsAbs(c.Home) || c.Version == "" {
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
	hash := idx.LastGood[contextKey(repo)]
	for _, entry := range idx.Entries {
		if hash != "" && entry.PolicyHash == hash && entry.matchesHeld(ref) {
			return c.loadPolicy(ctx, entry)
		}
	}
	return nil, ErrCache
}

// guardCurrent reports whether a cached policy embeds the scope guard of the built-in layer.
// The built-in layer is not an input of the inputs digest, so an entry compiled before the
// protected set was embedded, or for another set, matches the digest and is compiled again.
func (c *Cache) guardCurrent(compiled *policy.Compiled) bool {
	return slices.Equal(compiled.Scopes[action.ScopeGuard], c.Builtin.Scopes[action.ScopeGuard])
}

func (c *Cache) policyPath(hash string) string {
	// Only a validated digest reaches this method; omit ':' for Windows filenames.
	return filepath.Join(c.Home, "state", "compiled", strings.TrimPrefix(hash, "sha256:")+".json")
}

func (c *Cache) loadPolicy(ctx context.Context, entry cacheEntry) (*policy.Compiled, error) {
	data, present, err := readBounded(ctx, c.policyPath(entry.PolicyHash), 8<<20)
	if err != nil || !present || policy.Digest(data) != entry.FileSHA256 {
		return nil, ErrCache
	}
	compiled, err := policy.Decode(data)
	if err != nil || compiled.PolicyHash != entry.PolicyHash || compiled.SecrunaVersion != c.Version {
		return nil, ErrCache
	}
	return compiled, nil
}

func fileError(err error) error {
	var pathErr *os.PathError
	var linkErr *os.LinkError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	} else if errors.As(err, &linkErr) {
		err = linkErr.Err
	}
	return fmt.Errorf("%w: %w", ErrCache, err)
}

func readBounded(ctx context.Context, path string, limit int64) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInput, err)
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false, ErrInput
	}
	f, err := os.Open(path) //nolint:gosec // G304: caller-resolved local policy or validated cache path.
	if err != nil {
		return nil, false, fileError(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(f, limit+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || int64(len(data)) > limit {
		return nil, false, ErrInput
	}
	return data, true, nil
}

func atomicWrite(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrCache, err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return fileError(err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fileError(err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fileError(err)
	}
	return nil
}
