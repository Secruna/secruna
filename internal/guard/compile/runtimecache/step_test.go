// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/gen"
)

// devicePolicy is the benchmark policy of 200 rules, 20 scopes and 50 MCP servers as a user document: its path
// rules that do not block leave the protected set out, as tools/benchhook writes them, because a user rule that
// relaxes a final built-in rule makes the policy invalid.
func devicePolicy(tb testing.TB) string {
	tb.Helper()
	var doc map[string]any
	if err := json.Unmarshal(gen.Policy(200, 20, 50), &doc); err != nil {
		tb.Fatal(err)
	}
	rules, _ := doc["rules"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		when, _ := rule["when"].(map[string]any)
		if rule["then"] == "blocked" || when["path_not_in"] != nil {
			continue
		}
		if when["path_in"] != nil || when["path_any_in"] != nil || when["path_glob"] != nil {
			when["path_not_in"] = []string{action.ScopeGuard}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		tb.Fatal(err)
	}
	return string(out)
}

// deviceFixture is a cache on this operating system as the hook configures it: the benchmark policy of 200 rules
// as the user policy, the built-in layer with the protected set of the device, and one compiled entry.
func deviceFixture(tb testing.TB) (*Cache, Repository, selfprotect.Host, action.PathContext) {
	tb.Helper()
	c, repo, _ := fixture(tb)
	home := tb.TempDir()
	writePolicy(tb, filepath.Join(c.Home, "policy.yaml"), devicePolicy(tb))
	host, err := selfprotect.DeviceHost(runtime.GOOS, home, c.Home, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if c.Guard, err = selfprotect.Protected(host); err != nil {
		tb.Fatal(err)
	}
	c.Downgrades = policy.BuiltinDowngrades
	c.Builtin, c.LoadBuiltin = nil, func() (*policy.Document, error) { return selfprotect.Embedded(host) }
	lookup(tb, c, repo)
	return c, repo, host, action.PathContext{OS: runtime.GOOS, Home: home, Cwd: repo.Root}
}

// TestCacheWarmHelperProcess is not a test: it is one process of TestCacheWarmHitsHoldNoLock. Arguments: home and
// repository root. It prints "hit" for each lock-free hit. Run as a test, it returns at once.
func TestCacheWarmHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || len(os.Args) != i+4 || os.Args[i+1] != "runtimecache-warm" {
		return
	}
	c, repo, _ := fixture(t)
	c.Home, repo.Root = os.Args[i+2], os.Args[i+3]
	c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	for range 5 {
		if lookup(t, c, repo).Hit {
			if _, err := os.Stdout.WriteString("hit\n"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestCacheWarmHitsHoldNoLock: two processes load a warm policy at once while a third holds the exclusive lock of
// the cache, so neither of them waits for it or takes it.
func TestCacheWarmHitsHoldNoLock(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	lookup(t, c, repo)
	lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	outputs, cmds := make([]bytes.Buffer, 2), make([]*exec.Cmd, 2)
	for i := range cmds {
		cmds[i] = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCacheWarmHelperProcess$", "--", "runtimecache-warm", //nolint:gosec // G702: the test binary runs itself as the helper.
			c.Home, repo.Root)
		cmds[i].Stdout, cmds[i].Stderr = &outputs[i], &outputs[i]
		if err := cmds[i].Start(); err != nil {
			t.Fatal(err)
		}
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil || strings.Count(outputs[i].String(), "hit\n") != 5 {
			t.Errorf("process %d: %v\n%s", i, err, outputs[i].String())
		}
	}
}

// TestCacheCorruptEntryTakesTheLock: a policy file with one changed byte inside the reason of a rule still decodes,
// so only its checksum tells. It is no warm hit: without the lock there is no policy, and with it the entry is
// compiled again.
func TestCacheCorruptEntryTakesTheLock(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	first := lookup(t, c, repo)
	path := c.policyPath(first.Policy.PolicyHash)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Replace(good, []byte("Local rule."), []byte("Local rulf."), 1)
	for name, decode := range map[string]func([]byte) (*policy.Compiled, error){"in full": policy.Decode, "verified": policy.DecodeVerified} {
		if p, err := decode(flipped); err != nil || p.Layers[len(p.Layers)-1].Rules[0].Reason != "Local rulf." {
			t.Fatalf("%s: the changed file must decode, or this test does not prove the checksum: %v", name, err)
		}
	}
	writePolicy(t, path, string(flipped))

	lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	r, lookupErr := c.Lookup(t.Context(), repo)
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(lookupErr, ErrCache) || r.Policy != nil {
		t.Fatalf("a corrupt entry without the lock: policy %t, %v; want ErrCache", r.Policy != nil, lookupErr)
	}

	c.LockOptions = fslock.Options{}
	if r := lookup(t, c, repo); r.Hit || r.FailureKind != "compiled_cache_corrupt" || decision(t, r.Policy) != policy.DecisionBlocked {
		t.Fatalf("a corrupt entry with the lock: %+v", r)
	}
	if again, err := os.ReadFile(path); err != nil || !bytes.Equal(again, good) {
		t.Errorf("the entry was not written again: %v", err)
	}
}

// TestCacheWarmHitAllocations bounds the work of a warm hit without a clock: the lookup and the binding of the
// policy of 200 rules, which does not read the when blocks of the rules.
func TestCacheWarmHitAllocations(t *testing.T) {
	c, repo, _, paths := deviceFixture(t)
	scopes, err := action.NewScopes(paths, []string{repo.Root}, c.Guard)
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(5, func() {
		r := lookup(t, c, repo)
		if !r.Hit {
			t.Fatal("no warm hit")
		}
		if err := r.Policy.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: []string{repo.Root}}); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("%.0f allocations", allocs)
	if allocs > 6000 {
		t.Errorf("%.0f allocations for a warm hit, want at most 6000 (about 28000 with every member computed again)", allocs)
	}
}

// BenchmarkLookupWarmHit200Rules measures the parts of the policy load of a hook (guard-runtime §2.2 step 6) on a
// warm cache, each alone. It asserts no time.
func BenchmarkLookupWarmHit200Rules(b *testing.B) {
	c, repo, host, paths := deviceFixture(b)
	b.Run("protected", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			h, err := selfprotect.DeviceHost(host.OS, host.Home, host.GuardHome, nil)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := selfprotect.Protected(h); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("lookup", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !lookup(b, c, repo).Hit {
				b.Fatal("no warm hit")
			}
		}
	})
	b.Run("scopes", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := action.NewScopes(paths, []string{repo.Root}, c.Guard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("bind", func(b *testing.B) {
		loaded := lookup(b, c, repo).Policy
		scopes, err := action.NewScopes(paths, []string{repo.Root}, c.Guard)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if err := loaded.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: []string{repo.Root}}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("classify", func(b *testing.B) {
		loaded := lookup(b, c, repo).Policy
		b.ReportAllocs()
		for b.Loop() {
			if _, err := loaded.ClassifyTable(); err != nil {
				b.Fatal(err)
			}
			if _, err := loaded.ClassifyScope.ForDevice(paths); err != nil {
				b.Fatal(err)
			}
		}
	})
}
