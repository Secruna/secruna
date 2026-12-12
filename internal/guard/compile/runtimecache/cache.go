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
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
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

// Cache resolves local policy inputs and maintains guard-runtime §2.3's cache.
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
	LockOptions               fslock.Options
}

// LookupResult distinguishes a hit, compilation, corruption recovery and fallback.
// InputsDigest is the current input set, including when Policy is last good.
type LookupResult struct {
	Policy        *policy.Compiled
	InputsDigest  string
	Hit, LastGood bool
	FailureKind   string
}

// Lookup reads and hashes the sources and resolves them. A hit on the most recent index entry
// that is already the context's last good policy reads only atomically replaced files and takes
// no lock (guard-runtime §2.3 steps 1-3); a miss, a corrupt entry or an index reorder runs under
// an exclusive, bounded lock. A failed read, write, event append or fallback returns an error
// and no policy.
func (c *Cache) Lookup(ctx context.Context, repo Repository) (result LookupResult, err error) {
	if c.Now == nil || c.Emit == nil || c.Builtin == nil || c.Builtin.Layer != policy.LayerBuiltin ||
		!filepath.IsAbs(c.Home) || !filepath.IsAbs(repo.Root) || c.Version == "" || len(c.Version) > 256 || len(repo.Remote) > 4096 {
		return result, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("%w: %w", ErrInput, err)
	}
	in, err := c.inputs(ctx, repo)
	if err != nil {
		return result, err
	}
	result.InputsDigest = in.digest
	if compiled := c.warmHit(ctx, in.digest, contextKey(repo)); compiled != nil {
		result.Policy, result.Hit = compiled, true
		return result, nil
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
	return c.lookupLocked(ctx, repo, in, result)
}

// warmHit returns the cached policy of digest without the lock when the index needs no change:
// the entry is the most recent one and the context's last good. Any doubt returns nil, and the
// caller retries under the lock, which detects and repairs corruption.
func (c *Cache) warmHit(ctx context.Context, digest, key string) *policy.Compiled {
	idx, corrupt, err := c.loadIndex(ctx)
	if err != nil || corrupt || len(idx.Entries) == 0 {
		return nil
	}
	entry := idx.Entries[len(idx.Entries)-1]
	if entry.InputsDigest != digest || idx.LastGood[key] != entry.PolicyHash {
		return nil
	}
	compiled, err := c.loadPolicy(ctx, entry)
	if err != nil {
		return nil
	}
	compiled.InputsDigest = digest
	return compiled
}

func (c *Cache) lookupLocked(ctx context.Context, repo Repository, in localInputs, result LookupResult) (LookupResult, error) {
	idx, corrupt, err := c.loadIndex(ctx)
	if err != nil {
		return result, err
	}
	if corrupt {
		result.FailureKind = "compiled_cache_corrupt"
	}
	key := contextKey(repo)
	for i, entry := range idx.Entries {
		if entry.InputsDigest != in.digest {
			continue
		}
		compiled, err := c.loadPolicy(ctx, entry)
		if err != nil {
			result.FailureKind = "compiled_cache_corrupt"
			break
		}
		if i != len(idx.Entries)-1 || idx.LastGood[key] != entry.PolicyHash {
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
			if entry.PolicyHash == idx.LastGood[key] {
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
	data, err := compiled.Encode()
	if err != nil {
		return result, ErrCache
	}
	// Refuse oversized or undecodable output before publishing it as last good.
	if _, err := policy.Decode(data); err != nil {
		return result, ErrCache
	}
	entry := cacheEntry{InputsDigest: in.digest, PolicyHash: compiled.PolicyHash, FileSHA256: policy.Digest(data), CompiledAt: compiled.CompiledAt}
	if err := atomicWrite(ctx, c.policyPath(entry.PolicyHash), data); err != nil {
		return result, err
	}
	removed := idx.insert(entry, key)
	if err := c.saveIndex(ctx, idx); err != nil {
		return result, err
	}
	for _, hash := range removed {
		if err := os.Remove(c.policyPath(hash)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return result, fileError(err)
		}
	}
	result.Policy = compiled
	return result, nil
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
	hash := idx.LastGood[contextKey(repo)]
	for _, entry := range idx.Entries {
		if hash != "" && entry.PolicyHash == hash {
			return c.loadPolicy(ctx, entry)
		}
	}
	return nil, ErrCache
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
