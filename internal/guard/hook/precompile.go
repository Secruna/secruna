// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"os/user"
	"runtime"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
)

// engine is the version of the data of this binary that a compiled policy records (policy-language A.10 rule 4).
func engine() policy.Engine {
	return policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}
}

// Precompile compiles the effective policy of every repository context the hook has decided in, with the cache
// configuration of the pipeline, so that the first hook call after secruna sync wrote a bundle is a cache hit
// (guard-runtime §14.4 step 5, §2.3 step 4). version and env are the ones the hook is started with. The
// repository layer takes part only where the trust store holds its hash; nothing is logged for the others,
// because the hook logs them when it meets them.
func Precompile(ctx context.Context, home, version string, env func(string) string, now func() time.Time, held *runtimecache.Held) error {
	account, err := user.Current()
	if err != nil {
		return err
	}
	host, err := selfprotect.DeviceHost(runtime.GOOS, account.HomeDir, home, env)
	if err != nil {
		return err
	}
	builtin, err := selfprotect.Embedded(host) // the protected set is embedded as the scope guard
	if err != nil {
		return err
	}
	trust := state.TrustStore{Home: home, Now: now}
	cache := runtimecache.Cache{
		Home: home, Version: version, Builtin: builtin, Engine: engine(), Now: now, Downgrades: policy.BuiltinDowngrades,
		Trusted: func(ctx context.Context, r runtimecache.Repository, sum string) (bool, error) {
			e, ok, err := trust.Lookup(ctx, r.Root)
			return err == nil && ok && e.PolicySHA256 == sum, nil
		},
		// The cache index keeps only a digest of each context's root; the trust store names the roots whose
		// repository layer counts.
		TrustedRoots: func(ctx context.Context) []string {
			f, err := trust.Load(ctx)
			if err != nil {
				return nil
			}
			roots := make([]string, 0, len(f.Entries))
			for _, e := range f.Entries {
				roots = append(roots, e.RepoRoot)
			}
			return roots
		},
	}
	return cache.Precompile(ctx, held)
}
