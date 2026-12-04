// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import "github.com/secruna/secruna/internal/guard/compile/runtimecache"

// Cache resolves local policy inputs and maintains the compiled policy cache.
type Cache = runtimecache.Cache

// Repository carries the root and normalised remote resolved by the caller.
type Repository = runtimecache.Repository

// ErrorEvent is the allow-listed payload delivered to the caller's event writer.
type ErrorEvent = runtimecache.ErrorEvent

// LookupResult distinguishes a hit, compilation, corruption recovery and fallback.
type LookupResult = runtimecache.LookupResult

// Cache errors retain their identities for callers of the compile package.
var (
	ErrInput         = runtimecache.ErrInput
	ErrCache         = runtimecache.ErrCache
	ErrPolicyInvalid = runtimecache.ErrPolicyInvalid
)
