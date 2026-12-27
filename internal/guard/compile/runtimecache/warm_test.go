// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// TestCacheDecodesUnchangedFileOnce: a hook loads the same policy file through LastGood and through Lookup, and
// the decoded policy is the largest allocation of a call. Caches with the same Decoded share one decoded policy of the
// same bytes, while each caller gets a value of its own to bind, and the file is still read and checked every time.
func TestCacheDecodesUnchangedFileOnce(t *testing.T) {
	c, repo := guardFixture(t, []string{"/cached/**"})
	lookup(t, c, repo)
	alone, err := (&Cache{Home: c.Home, Version: c.Version}).LastGood(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	c.Decoded = &Decoded{}
	last, err := (&Cache{Home: c.Home, Version: c.Version, Decoded: c.Decoded}).LastGood(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if &alone.Layers[0] == &last.Layers[0] {
		t.Error("a cache without a Decoded shares the policy of another one")
	}
	warm := lookup(t, c, repo)
	if !warm.Hit {
		t.Fatal("expected a warm hit")
	}
	if last == warm.Policy {
		t.Fatal("two loads returned the same value; binding one would bind the other")
	}
	if &last.Layers[0] != &warm.Policy.Layers[0] {
		t.Error("an unchanged policy file was decoded twice")
	}

	// Binding and changing one value leaves the other and later loads alone.
	warm.Policy.InputsDigest = "changed"
	if d := writeDecision(t, warm.Policy, "/current/a", "/current/**"); d.Decision != "blocked" {
		t.Errorf("bound to /current: %s", d.Decision)
	}
	if d := writeDecision(t, last, "/current/a"); d.Decision != "auto" {
		t.Errorf("the other value took over the binding: %s by %s", d.Decision, d.RuleID)
	}
	if again := lookup(t, c, repo); again.Policy.InputsDigest != again.InputsDigest {
		t.Errorf("a later load has the inputs digest %q", again.Policy.InputsDigest)
	}

	path := c.policyPath(warm.Policy.PolicyHash)
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := c.LastGood(t.Context(), repo); err == nil || p != nil {
		t.Error("a changed policy file was answered from memory")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if p, err := c.LastGood(t.Context(), repo); err == nil || p != nil {
		t.Error("a removed policy file was answered from memory")
	}
}

// TestCacheLoadsBuiltinOnlyToCompile: parsing the built-in layer costs as much memory as the policy itself, and
// a warm hit needs only the protected set.
func TestCacheLoadsBuiltinOnlyToCompile(t *testing.T) {
	guard := []string{"/cached/**"}
	c, repo := guardFixture(t, guard)
	doc, loads := c.Builtin, 0
	c.Builtin, c.Guard = nil, guard
	c.LoadBuiltin = func() (*policy.Document, error) { loads++; return doc, nil }

	if r := lookup(t, c, repo); r.Hit || loads != 1 {
		t.Fatalf("cold: hit %t, %d loads; want a compilation with one load", r.Hit, loads)
	}
	r := lookup(t, c, repo)
	if !r.Hit || loads != 1 {
		t.Fatalf("warm: hit %t, %d loads; want a hit without another load", r.Hit, loads)
	}
	if d := writeDecision(t, r.Policy, "/cached/a"); d.Decision != "blocked" {
		t.Errorf("write into the protected set: %s", d.Decision)
	}

	// Another protected set is a miss, as with Builtin.
	after := []string{"/after/**"}
	doc.Scopes, c.Guard = map[string][]string{action.ScopeGuard: after}, after
	if r := lookup(t, c, repo); r.Hit || loads != 2 || !slices.Equal(r.Policy.Scopes[action.ScopeGuard], after) {
		t.Errorf("changed set: hit %t, %d loads, scope guard %v", r.Hit, loads, r.Policy.Scopes[action.ScopeGuard])
	}
}

// TestCacheBuiltinLoadFailsClosed:without a usable built-in layer nothing is compiled, and the last good policy
// is not a substitute.
func TestCacheBuiltinLoadFailsClosed(t *testing.T) {
	guard := []string{"/cached/**"}
	for name, load := range map[string]func(*policy.Document) (*policy.Document, error){
		"error":         func(*policy.Document) (*policy.Document, error) { return nil, errors.New("refused") },
		"nothing":       func(*policy.Document) (*policy.Document, error) { return nil, nil },
		"another layer": func(d *policy.Document) (*policy.Document, error) { d.Layer = policy.LayerUser; return d, nil },
		"another set": func(d *policy.Document) (*policy.Document, error) {
			d.Scopes = map[string][]string{action.ScopeGuard: {"/other/**"}}
			return d, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, repo := guardFixture(t, guard)
			lookup(t, c, repo) // the last good policy
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
			doc := c.Builtin
			c.Builtin, c.Guard = nil, guard
			c.LoadBuiltin = func() (*policy.Document, error) { return load(doc) }
			if r, err := c.Lookup(t.Context(), repo); err == nil || r.Policy != nil {
				t.Errorf("lookup: policy %t, error %v; want an error and no policy", r.Policy != nil, err)
			}
		})
	}
	c, repo := guardFixture(t, guard)
	lookup(t, c, repo)
	c.Builtin, c.LoadBuiltin = nil, func() (*policy.Document, error) { return nil, errors.New("unused") }
	if r, err := c.Lookup(t.Context(), repo); err == nil || r.Policy != nil {
		t.Error("a cache without a protected set to compare was accepted")
	}
}

// TestCacheWaiterTakesPublishedPolicy: hooks that start together on a cold cache wait for the one that compiles.
// Each of them takes the policy as soon as it is published, although the lock is still held: one after the other
// under the lock they would run out of their budget and lose their records. None of them parses the built-in layer,
// which would keep the one that compiles from the processor.
func TestCacheWaiterTakesPublishedPolicy(t *testing.T) {
	guard := []string{"/cached/**"}
	c, repo := guardFixture(t, guard)
	lookup(t, c, repo)
	doc, loads := c.Builtin, 0
	c.Builtin, c.Guard = nil, guard
	c.LoadBuiltin = func() (*policy.Document, error) { loads++; return doc, nil }
	dir := filepath.Join(c.Home, "state", "compiled")
	index, aside := filepath.Join(dir, "index.json"), filepath.Join(dir, "index.aside")
	if err := os.Rename(index, aside); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(dir, ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()

	const published, budget = 300 * time.Millisecond, time.Minute
	var waited time.Duration
	c.LockOptions = fslock.Options{
		Budget: budget,
		Now:    func() time.Time { return time.Unix(0, 0).Add(waited) },
		Sleep: func(d time.Duration) {
			if waited < published && waited+d >= published {
				if err := os.Rename(aside, index); err != nil {
					t.Error(err)
				}
			}
			waited += d
		},
	}
	if r := lookup(t, c, repo); !r.Hit {
		t.Error("the published policy was not used")
	}
	if waited < published || waited > published+2*warmPoll {
		t.Errorf("waited %v for a policy published after %v", waited, published)
	}

	// Without a published policy the wait ends at the budget, with an error and no policy.
	if err := os.Rename(index, aside); err != nil {
		t.Fatal(err)
	}
	waited = published
	if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrCache) || r.Policy != nil {
		t.Errorf("policy %t, error %v; want ErrCache and no policy", r.Policy != nil, err)
	}
	if got := waited - published; got != budget {
		t.Errorf("waited %v, want the budget %v", got, budget)
	}
	if loads != 0 {
		t.Errorf("a waiting hook parsed the built-in layer %d times", loads)
	}
}
