// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// Repository carries the root and normalised remote already resolved by the caller.
// An empty Remote uses <local>:<absolute root> as the last-good context key.
type Repository struct {
	Root   string `json:"root"`
	Remote string `json:"remote"`
}

type localInputs struct {
	docs   []policy.Input
	held   *Held // nil without a held bundle
	digest string
}

func (c *Cache) inputs(ctx context.Context, repo Repository, ref *heldRef) (localInputs, error) {
	var in localInputs
	fields := map[string]string{
		"bundle": "", "membership": "", "repo": "", "repo_remote": repo.Remote, "secruna": c.Version,
		"system": "", "user": "", "user_exceptions": "",
	}
	if ref != nil {
		fields["bundle"], fields["membership"] = ref.Bundle, ref.Membership
	}
	for _, file := range []struct {
		key, path, name string
		layer           policy.Layer
	}{
		{"system", c.SystemPath, "system", policy.LayerSystem},
		{"repo", filepath.Join(repo.Root, ".secruna", "policy.yaml"), "repo", policy.LayerRepo},
		{"user", filepath.Join(c.Home, "policy.yaml"), "user-0-policy", policy.LayerUser},
		{"user_exceptions", filepath.Join(c.Home, "exceptions.yaml"), "user-1-exceptions", policy.LayerUser},
	} {
		if file.path == "" || file.layer == policy.LayerRepo && (c.Trusted == nil || repo.Root == "") {
			continue
		}
		data, present, err := readBounded(ctx, file.path, policy.MaxFileSize)
		if err != nil && file.layer == policy.LayerRepo && ctx.Err() == nil {
			// Without a content hash the file cannot be trusted, so it is ignored like any untrusted one:
			// a clone must not be able to stop the policy of the other layers.
			continue
		}
		if err != nil {
			return in, err
		}
		if !present {
			continue
		}
		digest := policy.Digest(data)
		if file.layer == policy.LayerRepo {
			trusted, err := c.Trusted(ctx, repo, digest)
			if err != nil {
				return in, ErrInput
			}
			if !trusted {
				continue
			}
		}
		fields[file.key] = digest
		in.docs = append(in.docs, policy.Input{Data: data, File: file.name, Layer: file.layer})
	}
	// These fixed ASCII keys and one integer form a deliberately narrow JCS input.
	// String escaping follows RFC 8785; no general-purpose canonicaliser is needed.
	var b strings.Builder
	b.WriteByte('{')
	for i, key := range []string{"bundle", "membership", "repo", "repo_remote", "secruna", "system", "user", "user_exceptions"} {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + key + `":`)
		value := fields[key]
		if !utf8.ValidString(value) {
			return in, ErrInput
		}
		b.WriteByte('"')
		for _, r := range value {
			switch r {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if r < 0x20 {
					fmt.Fprintf(&b, `\u%04x`, r)
				} else {
					b.WriteRune(r)
				}
			}
		}
		b.WriteByte('"')
	}
	b.WriteString(`,"v":1}`)
	in.digest = policy.Digest([]byte(b.String()))
	return in, nil
}

// effective implements policy-language C.6 using the policy engine's merge and
// semantic checks. The documents of the held bundle take part in the stage mode. Logical file names keep paths out of diagnostics and order the
// two user documents as policy, then exceptions, independently of their disk paths.
//
// The protected set of the device is the scope guard of the built-in document
// (guard-runtime §10.1). The merge refuses a definition of a built-in scope, so the
// scope is taken out of a copy of the document first and written into the scopes of
// the effective policy after the checks: the cache file then carries it, and a
// policy loaded from the cache binds it. A built-in document without it embeds none.
func (c *Cache) effective(in localInputs) (*policy.Compiled, error) {
	builtin := *c.Builtin
	guard := builtin.Scopes[action.ScopeGuard]
	builtin.Scopes = maps.Clone(builtin.Scopes)
	delete(builtin.Scopes, action.ScopeGuard)
	sources := []policy.Source{{Doc: &builtin}}
	digests := map[string]string{}
	docs := in.docs
	if in.held != nil {
		docs = append(append([]policy.Input{}, in.held.Docs...), docs...)
	}
	for _, input := range docs {
		doc, err := policy.Parse(input.Data, policy.Options{File: input.File, Layer: input.Layer})
		if err != nil {
			return nil, ErrPolicyInvalid
		}
		sources = append(sources, policy.Source{Doc: doc, Team: input.Team})
		digests[input.File] = policy.Digest(input.Data)
	}
	opt, version := policy.MergeOptions{RepoTrusted: true}, 0
	if in.held != nil {
		opt.StageMode, version = in.held.Mode, in.held.Version
	}
	e := policy.Merge(sources, opt)
	for _, diagnostic := range policy.Check(e, policy.ValidateOptions{Today: c.Now().UTC().Format("2006-01-02")}) {
		if strings.HasPrefix(diagnostic.Code, "POL-E") {
			return nil, ErrPolicyInvalid
		}
	}
	if len(guard) > 0 {
		e.Scopes[action.ScopeGuard] = slices.Clone(guard)
	}
	compiled, err := policy.Compile(e, policy.CompileOptions{
		Engine: c.Engine, Digests: digests, BundleVersion: version,
		InputsDigest: in.digest, CompiledAt: c.Now().UTC().Format("2006-01-02T15:04:05Z"), SecrunaVersion: c.Version, Downgrades: c.Downgrades,
	})
	if err != nil {
		return nil, ErrPolicyInvalid
	}
	return compiled, nil
}
