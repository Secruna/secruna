// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// cachedIndex is the part of state/compiled/index.json that these tests read.
type cachedIndex struct {
	Entries []struct {
		PolicyHash string `json:"policy_hash"`
	} `json:"entries"`
	LastGood map[string]string `json:"last_good"`
}

func readCachedIndex(t *testing.T, home string) cachedIndex {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "state", "compiled", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx cachedIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatal(err)
	}
	return idx
}

// deviceGuard is the protected set that the hook computes for home on this host.
func deviceGuard(t *testing.T, home string) []string {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	host, err := selfprotect.DeviceHost(runtime.GOOS, account.HomeDir, home, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	guard, err := selfprotect.Protected(host)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// TestPrecompileEmbedsGuardScope (guard-runtime §10.1, §2.3 step 4): the policy that Precompile
// writes into the cache carries the protected set of the device as its scope guard, read back
// from the file on disk.
func TestPrecompileEmbedsGuardScope(t *testing.T) {
	h, run := heldBundleHome(t)
	run() // records the repository context that Precompile compiles for
	held := writeHeldBundle(t, h, false)
	if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
		t.Fatal(err)
	}
	idx := readCachedIndex(t, h.home)
	if len(idx.Entries) == 0 {
		t.Fatal("Precompile wrote no cache entry")
	}
	hash := idx.Entries[len(idx.Entries)-1].PolicyHash
	data, err := os.ReadFile(filepath.Join(h.home, "state", "compiled", strings.TrimPrefix(hash, "sha256:")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := policy.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	want := deviceGuard(t, h.home)
	if got := compiled.Scopes[action.ScopeGuard]; len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("cached policy: scope guard = %v; want the protected set %v", got, want)
	}
}

// TestPipelineGuardScopeMismatchFailsClosed: a policy whose scope guard is not the protected set
// of the device (here the last good policy that the cache falls back to when the user policy no
// longer compiles) is not evaluated: the hook fails closed.
func TestPipelineGuardScopeMismatchFailsClosed(t *testing.T) {
	h, run := heldBundleHome(t)
	if got, _ := run(); got.Code != 0 || strings.Contains(got.Stdout, `"deny"`) {
		t.Fatalf("negative control: the first call was not answered normally: %+v", got)
	}
	idx := readCachedIndex(t, h.home)
	if len(idx.LastGood) != 1 {
		t.Fatalf("want one repository context, got %v", idx.LastGood)
	}
	var remote string
	for key := range idx.LastGood {
		remote = key
	}
	// The cache is emptied, and the last good policy of the context is compiled again with a scope
	// guard that differs from the device's protected set.
	if err := os.RemoveAll(filepath.Join(h.home, "state", "compiled")); err != nil {
		t.Fatal(err)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	host, err := selfprotect.DeviceHost(runtime.GOOS, account.HomeDir, h.home, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	other, err := selfprotect.Embedded(host)
	if err != nil {
		t.Fatal(err)
	}
	other.Scopes[action.ScopeGuard] = append(slices.Clone(other.Scopes[action.ScopeGuard]), "/elsewhere/**")
	seed := runtimecache.Cache{
		Home: h.home, Version: "0.1.0", Builtin: other, Engine: engine(), Now: goldenStart,
		Emit: func(context.Context, runtimecache.ErrorEvent) error { return nil },
	}
	seeded, err := seed.Lookup(t.Context(), runtimecache.Repository{Root: h.repo, Remote: remote})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seeded.Policy.Scopes[action.ScopeGuard], "/elsewhere/**") {
		t.Fatalf("seed: the last good policy does not carry the other scope guard: %v", seeded.Policy.Scopes[action.ScopeGuard])
	}
	// A user policy that does not compile makes the hook fall back to that last good policy.
	h.write(h.home, "policy.yaml", "version: 1\nname: acme\nmode: enforce\nrules: [\n")
	got, _ := run()
	if got.Code != exitFailClosed || got.Stdout != "" {
		t.Errorf("a policy with another scope guard: %+v; want fail_closed (exit %d, no answer)", got, exitFailClosed)
	}
}
