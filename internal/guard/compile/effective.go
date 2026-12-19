// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"errors"
	"fmt"
	"strings"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// ErrEffective is wrapped by every error of Effective and Bind. The error text never holds a
// path or a value of a policy.
var ErrEffective = errors.New("compile: no effective policy")

// EffectiveInputs are the documents of a device and what the protected set is computed from.
type EffectiveInputs struct {
	Host selfprotect.Host
	// RepoTrusted is true only after the caller verifies the repository document's
	// content hash against the trust store. The zero value excludes that layer.
	RepoTrusted bool
	// Docs are the documents below the built-in layer. A document of layer builtin is refused:
	// the built-in layer comes from this binary only.
	Docs    []policy.Input
	Today   string // YYYY-MM-DD, for the validity checks of policy.Check
	Options policy.CompileOptions
}

// EffectivePolicy is a compiled policy with the protected set of its device (guard-runtime
// §10.1). Effective embeds the set in the policy it compiles as the scope guard, so it is part
// of that policy's serialised form and the matchers of a decoded copy hold it whatever built-in
// scopes the copy is bound to (policy.Compiled.Bind). Guard holds the same globs for the
// built-in scopes that Bind builds, which the classifier and the operand pass read.
type EffectivePolicy struct {
	Compiled *policy.Compiled
	Guard    []string
}

// Effective computes the protected set of in.Host and compiles the effective policy of
// policy-language C.6 with the built-in layer of internal/guard/selfprotect first. It is the
// library entry point for a caller without a policy cache. The hook does not call it: it
// compiles through runtimecache.Cache, whose built-in layer is selfprotect.Embedded, and that
// cache embeds the same set as the scope guard of every policy it compiles and stores. A host
// without a protected set, a document that does not parse or that has a POL-E diagnostic, and a
// policy without a compiled form give no policy (fail closed). Without Host.Resolve the paths
// are normalised with action.NormalisePath for the host.
func Effective(in EffectiveInputs) (*EffectivePolicy, error) {
	h := in.Host
	if h.Resolve == nil {
		ctx := action.PathContext{OS: h.OS, Home: h.Home, Env: h.Env}
		h.Resolve = func(p string) (string, bool) {
			n, info := action.NormalisePath(p, ctx)
			return n, !info.Unresolved
		}
	}
	guard, err := selfprotect.Protected(h)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEffective, err)
	}
	builtin, err := selfprotect.Builtin(h)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEffective, err)
	}
	sources, digests := []policy.Source{{Doc: builtin}}, map[string]string{}
	for _, d := range in.Docs {
		if d.Layer == policy.LayerBuiltin {
			return nil, fmt.Errorf("%w: a document claims the built-in layer", ErrEffective)
		}
		doc, err := policy.Parse(d.Data, policy.Options{File: d.File, Layer: d.Layer})
		if err != nil {
			return nil, fmt.Errorf("%w: a document does not parse", ErrEffective)
		}
		sources = append(sources, policy.Source{Doc: doc, Team: d.Team})
		digests[d.File] = policy.Digest(d.Data)
	}
	e := policy.Merge(sources, policy.MergeOptions{RepoTrusted: in.RepoTrusted})
	for _, d := range policy.Check(e, policy.ValidateOptions{Today: in.Today}) {
		if strings.HasPrefix(d.Code, "POL-E") {
			return nil, fmt.Errorf("%w: the policy is not valid", ErrEffective)
		}
	}
	// After the checks, which refuse a document that defines a built-in scope: the scope guard
	// of the compiled policy comes from this binary only.
	e.Scopes[action.ScopeGuard] = guard
	opt := in.Options
	opt.Digests = digests
	compiled, err := policy.Compile(e, opt)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEffective, err)
	}
	return &EffectivePolicy{Compiled: compiled, Guard: guard}, nil
}

// Bind builds the built-in scopes of the device with the protected set as scope guard and
// binds the compiled policy to them (policy.Compiled.Bind). It returns the scopes, which the
// classifier reads too. A policy without a protected set is not bound.
func (p *EffectivePolicy) Bind(paths action.PathContext, roots []string) (*action.Scopes, error) {
	if p == nil || p.Compiled == nil || len(p.Guard) == 0 {
		return nil, fmt.Errorf("%w: no protected set", ErrEffective)
	}
	scopes, err := action.NewScopes(paths, roots, p.Guard)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEffective, err)
	}
	if err := p.Compiled.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: roots}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEffective, err)
	}
	return scopes, nil
}
