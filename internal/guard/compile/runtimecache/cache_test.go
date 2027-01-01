// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func fixture(tb testing.TB) (*Cache, Repository, *[]ErrorEvent) {
	tb.Helper()
	builtin, err := policy.Parse([]byte("version: 1\nname: builtin\n"), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		tb.Fatal(err)
	}
	events := &[]ErrorEvent{}
	c := &Cache{
		Home: tb.TempDir(), Version: "0.1.0", Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Builtin: builtin,
		Now:  func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
		Emit: func(_ context.Context, e ErrorEvent) error { *events = append(*events, e); return nil },
	}
	return c, Repository{Root: tb.TempDir(), Remote: "example.com/acme/project"}, events
}

func writePolicy(tb testing.TB, path, data string) {
	tb.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		tb.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		tb.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			tb.Error(err)
		}
	}()
	if err := root.WriteFile(filepath.Base(path), []byte(data), 0o600); err != nil {
		tb.Fatal(err)
	}
}

func document(decision string) string {
	return "version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: fetch, when: {kind: net_fetch}, then: " + decision + ", reason: Local rule.}\n"
}

func lookup(tb testing.TB, c *Cache, repo Repository) LookupResult {
	tb.Helper()
	r, err := c.Lookup(tb.Context(), repo)
	if err != nil {
		tb.Fatal(err)
	}
	if r.Policy == nil {
		tb.Fatal("lookup returned no policy")
	}
	return r
}

func decision(tb testing.TB, c *policy.Compiled) policy.Decision {
	tb.Helper()
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	scopes, err := action.NewScopes(ctx, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if err := c.Bind(policy.Sets{Builtin: scopes, Paths: ctx}); err != nil {
		tb.Fatal(err)
	}
	return policy.Decision(c.Evaluate(policy.Subject{
		Action: &action.Action{Kind: "net_fetch", Session: schema.Session{Mode: "interactive"}},
		Now:    time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
	}).Decision)
}

func TestCacheHitMiss(t *testing.T) {
	c, repo, _ := fixture(t)
	clock, compilationReads := c.Now, 0
	c.Now = func() time.Time { compilationReads++; return clock() }
	path := filepath.Join(c.Home, "policy.yaml")
	writePolicy(t, path, document("ask"))
	first := lookup(t, c, repo)
	if first.Hit || first.LastGood || decision(t, first.Policy) != policy.DecisionAsk {
		t.Fatalf("first lookup: %+v", first)
	}
	for range 3 {
		if r := lookup(t, c, repo); !r.Hit || r.InputsDigest != first.InputsDigest {
			t.Fatalf("unchanged inputs missed: %+v", r)
		}
	}
	writePolicy(t, path, document("blocked"))
	second := lookup(t, c, repo)
	if second.Hit || second.InputsDigest == first.InputsDigest || decision(t, second.Policy) != policy.DecisionBlocked {
		t.Fatalf("edited policy was not recompiled: %+v", second)
	}
	if !lookup(t, c, repo).Hit {
		t.Fatal("edited policy compiled more than once")
	}
	if compilationReads != 4 { // validation date and compiled_at, twice
		t.Fatalf("compile-only clock reads: %d, want 4 for two compilations", compilationReads)
	}
}

func TestCacheCorrupt(t *testing.T) {
	for _, kind := range []string{"flipped byte", "decode", "missing", "wrong identity", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			c, repo, _ := fixture(t)
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
			first := lookup(t, c, repo)
			path := c.policyPath(first.Policy.PolicyHash)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "oversized":
				writePolicy(t, path, strings.Repeat(" ", (8<<20)+1))
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "flipped byte":
				// The flipped file is still a valid compiled policy with the right identity: only its checksum differs.
				i := bytes.Index(data, []byte(first.Policy.CompiledAt))
				if i < 0 {
					t.Fatal("the cache file has no compilation time")
				}
				data[i+len("2026-11-2")] ^= 1
				if flipped, err := policy.Decode(data); err != nil || flipped.PolicyHash != first.Policy.PolicyHash || flipped.CompiledAt == first.Policy.CompiledAt {
					t.Fatalf("the flipped file must decode, or this case does not prove the checksum: %v", err)
				}
				writePolicy(t, path, string(data))
			default:
				if kind == "decode" {
					data = []byte("{")
				} else {
					data = bytes.ReplaceAll(data, []byte(first.Policy.PolicyHash), []byte(policy.Digest([]byte("other"))))
				}
				writePolicy(t, path, string(data))
				idx := indexOf(t, c)
				idx.Entries[0].FileSHA256 = policy.Digest(data)
				putIndex(t, c, idx)
			}
			r := lookup(t, c, repo)
			if r.Hit || r.FailureKind != "compiled_cache_corrupt" || decision(t, r.Policy) != decision(t, first.Policy) {
				t.Fatalf("corruption recovery: %+v", r)
			}
			if !lookup(t, c, repo).Hit {
				t.Fatal("repaired file did not hit")
			}
		})
	}
}

func indexOf(tb testing.TB, c *Cache) cacheIndex {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join(c.Home, "state", "compiled", "index.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var idx cacheIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		tb.Fatal(err)
	}
	return idx
}

func putIndex(tb testing.TB, c *Cache, idx cacheIndex) {
	tb.Helper()
	data, err := json.Marshal(idx)
	if err != nil {
		tb.Fatal(err)
	}
	writePolicy(tb, filepath.Join(c.Home, "state", "compiled", "index.json"), string(data))
}

func TestCacheLastGood(t *testing.T) {
	c, repo, events := fixture(t)
	path := filepath.Join(c.Home, "policy.yaml")
	writePolicy(t, path, document("blocked"))
	good := lookup(t, c, repo)
	writePolicy(t, path, "version: [invalid]\n")
	for range 10 {
		fresh := *c // a hook has no memory of the previous hook process
		r := lookup(t, &fresh, repo)
		if !r.LastGood || r.Hit || r.InputsDigest == good.InputsDigest || r.FailureKind != "policy_invalid" || decision(t, r.Policy) != policy.DecisionBlocked {
			t.Fatalf("last good: %+v", r)
		}
	}
	if len(*events) != 1 || (*events)[0].Type != "guard.error" || (*events)[0].Code != "policy.invalid" {
		t.Fatalf("events: %+v", *events)
	}
	writePolicy(t, path, "version: 2\n")
	lookup(t, c, repo)
	if len(*events) != 2 {
		t.Fatalf("distinct invalid inputs: %d events", len(*events))
	}
	repo.Remote = "example.com/acme/other"
	if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrPolicyInvalid) || r.Policy != nil {
		t.Fatalf("another context used last good: %+v, %v", r, err)
	}
}

func TestCacheEviction(t *testing.T) {
	c, repo, _ := fixture(t)
	path := filepath.Join(c.Home, "policy.yaml")
	var digests []string
	for i := range 64 {
		writePolicy(t, path, document("blocked")+fmt.Sprintf("# revision %d\n", i))
		digests = append(digests, lookup(t, c, repo).InputsDigest)
	}
	writePolicy(t, path, document("blocked")+"# revision 0\n")
	if !lookup(t, c, repo).Hit {
		t.Fatal("first entry disappeared early")
	}
	writePolicy(t, path, document("blocked")+"# revision 64\n")
	lookup(t, c, repo)
	idx := indexOf(t, c)
	if len(idx.Entries) != 64 {
		t.Fatalf("entries: %d", len(idx.Entries))
	}
	var got []string
	for _, e := range idx.Entries {
		got = append(got, e.InputsDigest)
	}
	if !slices.Contains(got, digests[0]) || slices.Contains(got, digests[1]) {
		t.Fatal("eviction was not LRU")
	}
}

func TestEffectiveLocalLayers(t *testing.T) {
	c, repo, _ := fixture(t)
	c.SystemPath = filepath.Join(t.TempDir(), "policy.yaml")
	writePolicy(t, c.SystemPath, strings.Replace(document("blocked"), "reason:", "relaxable_by: [user], reason:", 1))
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), "version: 1\nname: user\n")
	repoPath := filepath.Join(repo.Root, ".secruna", "policy.yaml")
	writePolicy(t, repoPath, "invalid repository document")
	untrusted := lookup(t, c, repo)
	if decision(t, untrusted.Policy) != policy.DecisionBlocked {
		t.Fatal("untrusted repository relaxed system")
	}
	trustedText := "version: 1\nname: repo\nrules:\n  - {id: other, when: {kind: file_write}, then: blocked, reason: Local rule.}\n"
	writePolicy(t, repoPath, trustedText)
	if r := lookup(t, c, repo); !r.Hit || r.InputsDigest != untrusted.InputsDigest {
		t.Fatal("untrusted input affected digest")
	}
	c.Trusted = func(_ context.Context, _ Repository, digest string) (bool, error) {
		return digest == policy.Digest([]byte(trustedText)), nil
	}
	r := lookup(t, c, repo)
	var got []policy.Layer
	for _, l := range r.Policy.Layers {
		got = append(got, l.Layer)
	}
	want := []policy.Layer{policy.LayerBuiltin, policy.LayerSystem, policy.LayerRepo, policy.LayerUser}
	if r.Hit || !slices.Equal(got, want) {
		t.Fatalf("layers: %v", got)
	}
	writePolicy(t, filepath.Join(c.Home, "exceptions.yaml"), `version: 1
name: exc-00000001
mode: enforce
exceptions:
  - {id: exc-00000002, relaxes: fetch, relaxes_layer: system, when: {kind: net_fetch}, then: ask, reason: Local exception., granted_at: "2026-11-26", expires: "2026-12-01"}
`)
	r = lookup(t, c, repo)
	if r.Hit || len(r.Policy.Exceptions) != 1 || decision(t, r.Policy) != policy.DecisionAsk {
		t.Fatalf("user exceptions were not applied: hit=%v, fallback=%v, exceptions=%d, decision=%s", r.Hit, r.LastGood, len(r.Policy.Exceptions), decision(t, r.Policy))
	}
	c.Trusted = nil
	if r := lookup(t, c, repo); r.Hit || slices.ContainsFunc(r.Policy.Layers, func(l policy.CompiledLayer) bool { return l.Layer == policy.LayerRepo }) {
		t.Fatal("trust revocation retained repo")
	}
}

// TestCacheRepositoryTrustDecision checks an explicit denial, acceptance by content hash,
// revocation of unchanged content, and rejection of an edit after acceptance.
func TestCacheRepositoryTrustDecision(t *testing.T) {
	c, repo, events := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
	baseline := lookup(t, c, repo)
	path := filepath.Join(repo.Root, ".secruna", "policy.yaml")
	text := document("blocked")
	approved, calls := "", 0
	expectedDigest := ""
	c.Trusted = func(_ context.Context, got Repository, digest string) (bool, error) {
		calls++
		if got != repo || digest != expectedDigest {
			t.Fatal("trust callback did not receive the repository and current content hash")
		}
		return digest == approved, nil
	}
	for _, step := range []struct {
		name, text, approved string
		trusted, hit         bool
	}{
		{"deny invalid content", "invalid repository document", "", false, true},
		{"deny valid content", text, "", false, true},
		{"accept content hash", text, policy.Digest([]byte(text)), true, false},
		{"accept cached content", text, policy.Digest([]byte(text)), true, true},
		{"revoke cached content", text, "", false, true},
		{"accept again", text, policy.Digest([]byte(text)), true, true},
		{"deny edited content", text + "# edited\n", policy.Digest([]byte(text)), false, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			writePolicy(t, path, step.text)
			approved, expectedDigest = step.approved, policy.Digest([]byte(step.text))
			before := calls
			r := lookup(t, c, repo)
			if calls == before {
				t.Fatal("lookup did not ask the trust authority")
			}
			if r.Hit != step.hit || r.LastGood || r.FailureKind != "" {
				t.Fatalf("lookup: hit=%t, last_good=%t, failure=%q", r.Hit, r.LastGood, r.FailureKind)
			}
			hasRepo := slices.ContainsFunc(r.Policy.Layers, func(l policy.CompiledLayer) bool { return l.Layer == policy.LayerRepo })
			if hasRepo != step.trusted {
				t.Fatalf("repository layer present=%t, trusted=%t", hasRepo, step.trusted)
			}
			want := policy.DecisionAsk
			if step.trusted {
				want = policy.DecisionBlocked
				if r.InputsDigest == baseline.InputsDigest || r.Policy.PolicyHash == baseline.Policy.PolicyHash {
					t.Fatal("accepted repository did not change the cache identity")
				}
			} else if r.InputsDigest != baseline.InputsDigest || r.Policy.PolicyHash != baseline.Policy.PolicyHash {
				t.Fatal("denied repository changed the cache identity")
			}
			if got := decision(t, r.Policy); got != want {
				t.Fatalf("decision=%s, want %s", got, want)
			}
			if len(*events) != 0 {
				t.Fatal("repository trust decision produced a policy error")
			}
		})
	}
}

func TestCacheRefuses(t *testing.T) {
	for _, input := range []string{"", "unknown: true\n", document("maybe"), strings.Repeat("x", policy.MaxFileSize+1), "version: 1\nname: acme\nrules:\n  - {id: bad, when: {path_any_in: absent}, then: auto, reason: Unknown scope.}\n"} {
		c, repo, _ := fixture(t)
		writePolicy(t, filepath.Join(c.Home, "policy.yaml"), input)
		if r, err := c.Lookup(t.Context(), repo); err == nil || r.Policy != nil {
			t.Fatal("invalid input yielded policy")
		}
	}
	c, repo, _ := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := c.Lookup(ctx, repo); err == nil || r.Policy != nil {
		t.Fatal("cancelled lookup yielded policy")
	}
}

func TestCacheUntrustedLargeRepository(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	first := lookup(t, c, repo)
	writePolicy(t, filepath.Join(repo.Root, ".secruna", "policy.yaml"), strings.Repeat("x", policy.MaxFileSize+1))
	r := lookup(t, c, repo)
	if !r.Hit || r.InputsDigest != first.InputsDigest {
		t.Fatal("repository affected lookup without a trust authority")
	}
}

// A repository file that cannot be read within the limits has no content hash and so cannot be trusted: it is
// ignored like any untrusted file and does not stop the policy of the other layers.
func TestCacheUnreadableRepositoryIsUntrusted(t *testing.T) {
	for _, kind := range []string{"oversized", "directory", "parent is a file"} {
		t.Run(kind, func(t *testing.T) {
			c, repo, _ := fixture(t)
			dir := filepath.Join(repo.Root, ".secruna")
			path := filepath.Join(dir, "policy.yaml")
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
			baseline := lookup(t, c, repo)
			c.Trusted = func(context.Context, Repository, string) (bool, error) { return true, nil }
			writePolicy(t, path, "version: 1\nname: repo\n")
			if r := lookup(t, c, repo); r.Hit || r.InputsDigest == baseline.InputsDigest {
				t.Fatal("the trusted repository document was not applied")
			}
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "oversized":
				writePolicy(t, path, strings.Repeat("x", policy.MaxFileSize+1))
			case "directory":
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "parent is a file":
				writePolicy(t, dir, "")
			}
			c.Trusted = func(context.Context, Repository, string) (bool, error) {
				t.Error("trust was asked for a file without a content hash")
				return true, nil
			}
			r := lookup(t, c, repo)
			if !r.Hit || r.InputsDigest != baseline.InputsDigest || decision(t, r.Policy) != policy.DecisionBlocked {
				t.Fatalf("unreadable repository file changed the policy: %+v", r)
			}
		})
	}
}

func TestInputsDigest(t *testing.T) {
	c, repo, _ := fixture(t)
	repo.Remote = "example.com/acme/<>&\u2028\x01\"\\\n"
	data := document("blocked")
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), data)
	in, err := c.inputs(t.Context(), repo, nil)
	want := `{"bundle":"","membership":"","repo":"","repo_remote":"example.com/acme/<>&` + "\u2028" + `\u0001\"\\\n","secruna":"0.1.0","system":"","user":"` + policy.Digest([]byte(data)) + `","user_exceptions":"","v":1}`
	if err != nil || in.digest != policy.Digest([]byte(want)) {
		t.Fatalf("JCS digest: %s, %v", in.digest, err)
	}
}

func TestCacheMalformedIndex(t *testing.T) {
	for _, text := range []string{"{", "null", `{"entries":[{"policy_hash":"../../other"}],"last_good":{},"reported":{}}`} {
		c, repo, _ := fixture(t)
		writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
		writePolicy(t, filepath.Join(c.Home, "state", "compiled", "index.json"), text)
		r := lookup(t, c, repo)
		if r.Hit || r.FailureKind != "compiled_cache_corrupt" || decision(t, r.Policy) != policy.DecisionBlocked {
			t.Fatal("malformed index was used")
		}
	}
}

// "reported" is optional: an index with only the entries and last_good keeps both.
func TestCacheIndexWithoutReported(t *testing.T) {
	for _, reported := range []string{"absent", "null"} {
		t.Run(reported, func(t *testing.T) {
			c, repo, events := fixture(t)
			user, path := filepath.Join(c.Home, "policy.yaml"), filepath.Join(c.Home, "state", "compiled", "index.json")
			writePolicy(t, user, document("blocked"))
			first := lookup(t, c, repo)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var idx map[string]json.RawMessage
			if err := json.Unmarshal(data, &idx); err != nil {
				t.Fatal(err)
			}
			delete(idx, "contexts")
			delete(idx, "reported")
			if reported == "null" {
				idx["reported"] = json.RawMessage("null")
			}
			if data, err = json.Marshal(idx); err != nil {
				t.Fatal(err)
			}
			writePolicy(t, path, string(data))
			if r := lookup(t, c, repo); !r.Hit || r.FailureKind != "" || r.InputsDigest != first.InputsDigest {
				t.Fatalf("the entries were discarded: %+v", r)
			}
			writePolicy(t, path, string(data))
			writePolicy(t, user, "version: [invalid]\n")
			for range 3 {
				if r := lookup(t, c, repo); !r.LastGood || r.Policy.PolicyHash != first.Policy.PolicyHash {
					t.Fatalf("last good was discarded: %+v", r)
				}
			}
			if len(*events) != 1 {
				t.Fatalf("events: %d, want 1", len(*events))
			}
		})
	}
}

// An index that is larger than any this package writes is rebuilt like a corrupt one, not refused until repaired by hand.
func TestCacheOversizedIndexIsRebuilt(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	lookup(t, c, repo)
	writePolicy(t, filepath.Join(c.Home, "state", "compiled", "index.json"), strings.Repeat(" ", maxIndexBytes+1))
	if r := lookup(t, c, repo); r.Hit || r.FailureKind != "compiled_cache_corrupt" || decision(t, r.Policy) != policy.DecisionBlocked {
		t.Fatalf("oversized index: %+v", r)
	}
	if !lookup(t, c, repo).Hit {
		t.Fatal("the rebuilt index did not hit")
	}
}

// indexSize is the size of index.json on disk.
func indexSize(tb testing.TB, c *Cache) int64 {
	tb.Helper()
	info, err := os.Stat(filepath.Join(c.Home, "state", "compiled", "index.json"))
	if err != nil {
		tb.Fatal(err)
	}
	return info.Size()
}

// An index filled with contexts up to its size limit still accepts a new context: old contexts make room.
func TestCacheContextsAreBounded(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	hash := lookup(t, c, repo).Policy.PolicyHash
	idx := indexOf(t, c)
	for i := range 250 {
		idx.LastGood[fmt.Sprintf("example.com/acme/%03d/", i)+strings.Repeat("x", 4000)] = hash
	}
	putIndex(t, c, idx)
	if size := indexSize(t, c); size > maxIndexBytes || size < maxIndexBytes*9/10 {
		t.Fatalf("seed: the index has %d bytes", size)
	}
	for i := range 3 {
		repo.Remote = fmt.Sprintf("example.com/acme/new-%d/", i) + strings.Repeat("<", 4000) // six bytes each in JSON
		first := lookup(t, c, repo)
		if r := lookup(t, c, repo); !r.Hit || r.InputsDigest != first.InputsDigest {
			t.Fatal("the new context was not recorded")
		}
		if last, err := c.LastGood(t.Context(), repo); err != nil || last.PolicyHash != hash {
			t.Fatalf("the new context has no last good policy: %v", err)
		}
	}
	if size := indexSize(t, c); size > maxIndexBytes/2 {
		t.Fatalf("the index still has %d bytes", size)
	}
}

// The contexts of the least recently used policies make room first, then by key; the context of the lookup stays.
func TestIndexBoundOrder(t *testing.T) {
	hash := func(s string) string { return policy.Digest([]byte(s)) }
	idx := cacheIndex{
		Entries:  []cacheEntry{{PolicyHash: hash("old")}, {PolicyHash: hash("new")}},
		LastGood: map[string]string{"keep": hash("old"), "gone": hash("old")},
		Contexts: map[string]contextRef{"keep": {}, "gone": {}, "no policy": {}},
		Reported: map[string]bool{},
	}
	long := strings.Repeat("x", 4000)
	for i := range 20 {
		idx.LastGood[fmt.Sprintf("%02d", i)+long] = hash("new")
	}
	idx.bound("keep")
	if _, ok := idx.LastGood["gone"]; ok || idx.LastGood["keep"] != hash("old") {
		t.Fatal("the context of the lookup must stay and the other context of the old policy must go")
	}
	if _, ok := idx.Contexts["keep"]; !ok || len(idx.Contexts) != 1 {
		t.Fatalf("contexts: %d, want only the one of the lookup", len(idx.Contexts))
	}
	kept := len(idx.LastGood) - 1
	if kept == 0 || kept == 20 {
		t.Fatalf("kept %d of 20 contexts", kept)
	}
	for i := range 20 {
		if _, ok := idx.LastGood[fmt.Sprintf("%02d", i)+long]; ok != (i < kept) {
			t.Fatalf("context %d kept=%v; want the first %d by key", i, ok, kept)
		}
	}
}

// Many distinct invalid policies neither fill the index nor cost the fallback, and each is still reported once.
func TestCacheReportedIsBounded(t *testing.T) {
	c, repo, events := fixture(t)
	path := filepath.Join(c.Home, "policy.yaml")
	writePolicy(t, path, document("blocked"))
	good := lookup(t, c, repo)
	idx := indexOf(t, c)
	const member = 79 // bytes of one reported digest in the file: the seed leaves no room for another one
	for i := range (maxIndexBytes - indexSize(t, c)) / member {
		idx.Reported[policy.Digest(fmt.Appendf(nil, "%d", i))] = true
	}
	putIndex(t, c, idx)
	if size := indexSize(t, c); size > maxIndexBytes || size+member <= maxIndexBytes {
		t.Fatalf("seed: the index has %d bytes", size)
	}
	for i := range 3 {
		writePolicy(t, path, fmt.Sprintf("version: [invalid]\n# revision %d\n", i))
		for range 10 {
			if r := lookup(t, c, repo); !r.LastGood || r.Policy.PolicyHash != good.Policy.PolicyHash {
				t.Fatalf("fallback: %+v", r)
			}
		}
		if len(*events) != i+1 {
			t.Fatalf("events: %d, want %d", len(*events), i+1)
		}
	}
	if n := len(indexOf(t, c).Reported); n != 3 {
		t.Fatalf("reported digests: %d, want 3", n)
	}
}

func TestCacheOtherInputs(t *testing.T) {
	c, repo, _ := fixture(t)
	c.SystemPath = filepath.Join(t.TempDir(), "policy.yaml")
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	previous := lookup(t, c, repo)
	for _, change := range []func(){
		func() { writePolicy(t, c.SystemPath, "version: 1\nname: system\nmode: enforce\n") },
		func() { writePolicy(t, filepath.Join(c.Home, "exceptions.yaml"), "version: 1\nname: exc-00000001\n") },
		func() { c.Version = "0.1.1" },
		func() { repo.Remote = "example.com/acme/other" },
		func() {
			if err := os.Remove(filepath.Join(c.Home, "policy.yaml")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		change()
		next := lookup(t, c, repo)
		if next.Hit || next.InputsDigest == previous.InputsDigest {
			t.Fatal("input change did not invalidate")
		}
		if !lookup(t, c, repo).Hit {
			t.Fatal("stable input missed")
		}
		previous = next
	}
}

func TestCacheFailurePaths(t *testing.T) {
	for _, fault := range []string{"event", "last good", "index bomb", "index write", "trust", "lock"} {
		t.Run(fault, func(t *testing.T) {
			c, repo, _ := fixture(t)
			path := filepath.Join(c.Home, "policy.yaml")
			writePolicy(t, path, document("blocked"))
			good := lookup(t, c, repo)
			writePolicy(t, path, "version: [invalid]\n")
			switch fault {
			case "event":
				c.Emit = func(context.Context, ErrorEvent) error { return errors.New("event writer unavailable") }
			case "last good":
				writePolicy(t, c.policyPath(good.Policy.PolicyHash), "{")
			case "index bomb":
				writePolicy(t, filepath.Join(c.Home, "state", "compiled", "index.json"), strings.Repeat(" ", maxIndexBytes+1))
			case "index write":
				c.Emit = func(context.Context, ErrorEvent) error {
					path := filepath.Join(c.Home, "state", "compiled", "index.json")
					if err := os.Remove(path); err != nil {
						return err
					}
					return os.Mkdir(path, 0o700)
				}
			case "trust":
				writePolicy(t, filepath.Join(repo.Root, ".secruna", "policy.yaml"), document("blocked"))
				c.Trusted = func(context.Context, Repository, string) (bool, error) { return false, errors.New("trust unavailable") }
			case "lock":
				lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := lock.Release(); err != nil {
						t.Error(err)
					}
				})
				c.LockOptions = fslock.Options{Budget: time.Microsecond, Sleep: func(time.Duration) {}}
			}
			r, err := c.Lookup(t.Context(), repo)
			if err == nil || r.Policy != nil {
				t.Fatalf("fault returned policy: %+v, %v", r, err)
			}
			if strings.Contains(err.Error(), c.Home) {
				t.Fatal("error leaked a local path")
			}
		})
	}
}

// TestCacheWarmHitWithoutLock: a hit on a warm cache reads only atomically replaced files and so
// takes no lock (guard-runtime §2.3 steps 1-3). Parallel hooks must not fail closed because another
// process holds state/compiled/.lock; a miss and an index reorder still need it.
func TestCacheWarmHitWithoutLock(t *testing.T) {
	c, repo, _ := fixture(t)
	path := filepath.Join(c.Home, "policy.yaml")
	writePolicy(t, path, document("ask"))
	lookup(t, c, repo)
	writePolicy(t, path, document("blocked"))
	first := lookup(t, c, repo)
	lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lock.Release(); err != nil {
			t.Error(err)
		}
	})
	c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	for range 3 {
		r, err := c.Lookup(t.Context(), repo)
		if err != nil || !r.Hit || r.InputsDigest != first.InputsDigest || decision(t, r.Policy) != policy.DecisionBlocked {
			t.Fatalf("warm hit while the cache lock was held: %+v, %v", r, err)
		}
	}
	writePolicy(t, path, document("ask")) // cached, but not the most recent entry
	if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrCache) || r.Policy != nil {
		t.Fatalf("a hit that reorders the index ran without the lock: %+v, %v", r, err)
	}
	writePolicy(t, path, document("auto"))
	if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrCache) || r.Policy != nil {
		t.Fatalf("a miss ran without the lock: %+v, %v", r, err)
	}
}

// TestCacheHitAfterLockTimeout: when the wait for state/compiled/.lock runs out, the entry that another
// process published meanwhile is used. Without such an entry the lookup still returns no policy.
func TestCacheHitAfterLockTimeout(t *testing.T) {
	for _, published := range []string{"match", "other inputs", "corrupt", "nothing"} {
		t.Run(published, func(t *testing.T) {
			c, repo, _ := fixture(t)
			path := filepath.Join(c.Home, "policy.yaml")
			writePolicy(t, path, document("blocked"))
			first := lookup(t, c, repo)
			index := filepath.Join(c.Home, "state", "compiled", "index.json")
			data, err := os.ReadFile(index)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(index); err != nil {
				t.Fatal(err)
			}
			switch published {
			case "other inputs":
				writePolicy(t, path, document("ask"))
			case "corrupt":
				data = []byte("{")
			}
			lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := lock.Release(); err != nil {
					t.Error(err)
				}
			})
			waits := 0
			c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {
				waits++
				if published != "nothing" {
					writePolicy(t, index, string(data))
				}
			}}
			r, err := c.Lookup(t.Context(), repo)
			if waits == 0 {
				t.Fatal("the lookup did not wait for the lock")
			}
			if published != "match" {
				if !errors.Is(err, ErrCache) || r.Policy != nil || r.Hit {
					t.Fatalf("a policy without a matching entry: %+v, %v", r, err)
				}
				return
			}
			if err != nil || !r.Hit || r.InputsDigest != first.InputsDigest || decision(t, r.Policy) != policy.DecisionBlocked {
				t.Fatalf("the published entry was not used: %+v, %v", r, err)
			}
		})
	}
}

// TestCacheHelperProcess is not a test: it is one process of TestCacheConcurrentProcesses. Argument: home.
// It prints the policy hash of each of its lookups. Run as a test, it returns at once.
func TestCacheHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || len(os.Args) != i+3 || os.Args[i+1] != "runtimecache-helper" {
		return
	}
	c, repo, _ := fixture(t)
	c.Home, repo.Root = os.Args[i+2], filepath.Join(os.Args[i+2], "repo")
	c.LockOptions = fslock.Options{Budget: time.Minute}
	var hashes strings.Builder
	for range 5 {
		hashes.WriteString(lookup(t, c, repo).Policy.PolicyHash + "\n")
	}
	if _, err := os.Stdout.WriteString(hashes.String()); err != nil {
		t.Fatal(err)
	}
}

// TestCacheConcurrentProcesses: processes that start together on a cold cache all get the same policy, and
// leave one entry and a readable index.
func TestCacheConcurrentProcesses(t *testing.T) {
	c, repo, _ := fixture(t)
	repo.Root = filepath.Join(c.Home, "repo")
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	const processes = 8
	outputs := make([]bytes.Buffer, processes)
	cmds := make([]*exec.Cmd, processes)
	for i := range cmds {
		cmds[i] = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCacheHelperProcess$", "--", "runtimecache-helper", //nolint:gosec // G702: the test binary runs itself as the helper.
			c.Home)
		cmds[i].Stdout, cmds[i].Stderr = &outputs[i], &outputs[i]
		if err := cmds[i].Start(); err != nil {
			t.Fatal(err)
		}
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("process %d: %v\n%s", i, err, outputs[i].String())
		}
	}
	r := lookup(t, c, repo)
	if !r.Hit || decision(t, r.Policy) != policy.DecisionBlocked {
		t.Fatalf("no warm hit after the processes: %+v", r)
	}
	want := strings.Repeat(r.Policy.PolicyHash+"\n", 5)
	for i := range processes {
		if got := outputs[i].String(); !strings.HasPrefix(got, want) { // the test binary adds its own result line
			t.Errorf("process %d got the policies %q; want %q", i, got, want)
		}
	}
	if idx := indexOf(t, c); len(idx.Entries) != 1 {
		t.Errorf("%d index entries, want 1", len(idx.Entries))
	}
}

// index.json never holds a repository root, only its digest (guard-runtime §22 row "Redaction"): a root with a
// secret-shaped part reaches no file under SECRUNA_HOME. The context still gets the lock-free warm hit, and sync
// still compiles the trusted repository layer of that root, which it takes from the trusted roots.
func TestCacheIndexHoldsNoRoot(t *testing.T) {
	m, err := ruletest.Synthetic("github_token", "internal/guard/compile/runtimecache", 1)
	if err != nil {
		t.Fatal(err)
	}
	c, repo, _ := fixture(t)
	repo.Root = filepath.Join(repo.Root, "repo "+m)
	writePolicy(t, filepath.Join(repo.Root, ".secruna", "policy.yaml"), document("ask"))
	c.Trusted = func(context.Context, Repository, string) (bool, error) { return true, nil }
	first := lookup(t, c, repo)
	path := filepath.Join(c.Home, "state", "compiled", "index.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(m)) || bytes.Contains(data, []byte(filepath.Dir(repo.Root))) {
		t.Fatalf("index.json holds the repository root: %s", strings.ReplaceAll(string(data), m, "<marker>"))
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	r, lookupErr := c.Lookup(t.Context(), repo)
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if lookupErr != nil || !r.Hit || r.InputsDigest != first.InputsDigest {
		t.Fatalf("no warm hit while the cache lock was held: %+v, %v", r, lookupErr)
	}
	c.LockOptions = fslock.Options{}
	c.TrustedRoots = func(context.Context) []string { return []string{t.TempDir(), repo.Root} }
	if err := c.Precompile(t.Context(), writeHeld(t, c.Home, heldCase{})); err != nil {
		t.Fatal(err)
	}
	if r := lookup(t, c, repo); !r.Hit {
		t.Fatal("sync omitted the trusted repository layer of a root recorded only by its digest")
	}
}

// A shared inputs digest must still publish last_good for each local context.
func TestCacheWarmHitRecordsLastGood(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprintf("stale=%t", stale), func(t *testing.T) {
			c, repo, _ := fixture(t)
			repo.Remote = ""
			other := repo
			other.Root = t.TempDir()
			path := filepath.Join(c.Home, "policy.yaml")
			if stale {
				writePolicy(t, path, document("ask"))
				lookup(t, c, other)
			}
			writePolicy(t, path, document("blocked"))
			first := lookup(t, c, repo)
			lock, err := fslock.Acquire(t.Context(), filepath.Join(c.Home, "state", "compiled", ".lock"), fslock.Options{})
			if err != nil {
				t.Fatal(err)
			}
			c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
			r, lookupErr := c.Lookup(t.Context(), other)
			if err := lock.Release(); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(lookupErr, ErrCache) || r.Policy != nil || r.InputsDigest != first.InputsDigest {
				t.Fatalf("shared inputs bypassed last_good publication lock: hit=%v err=%v", r.Hit, lookupErr)
			}
			if r := lookup(t, c, other); !r.Hit || r.InputsDigest != first.InputsDigest {
				t.Fatal("identical local inputs did not share the warm entry")
			}
			last, err := c.LastGood(t.Context(), other)
			if err != nil || last.PolicyHash != first.Policy.PolicyHash {
				t.Fatalf("last_good was not published for the second context: %v", err)
			}
			writePolicy(t, path, "invalid")
			if r := lookup(t, c, other); !r.LastGood || decision(t, r.Policy) != policy.DecisionBlocked {
				t.Fatal("the second context lost its latest fallback policy")
			}
		})
	}
}

func TestCacheSharedFileAndLocalContexts(t *testing.T) {
	c, repo, _ := fixture(t)
	repo.Remote = ""
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("blocked"))
	first := lookup(t, c, repo)
	other := repo
	other.Root = t.TempDir()
	if r := lookup(t, c, other); !r.Hit || r.InputsDigest != first.InputsDigest {
		t.Fatal("identical local inputs did not share cache")
	}
	other.Remote = "example.com/acme/other"
	if r := lookup(t, c, other); r.Hit || r.Policy.PolicyHash != first.Policy.PolicyHash {
		t.Fatal("remote should change inputs, not policy hash")
	}
	if !lookup(t, c, repo).Hit {
		t.Fatal("shared filename invalidated original entry")
	}
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), "invalid")
	if !lookup(t, c, repo).LastGood || !lookup(t, c, other).LastGood {
		t.Fatal("lost last good")
	}
	other.Remote = ""
	other.Root = t.TempDir()
	if r, err := c.Lookup(t.Context(), other); err == nil || r.Policy != nil {
		t.Fatal("local context reused another root's last good")
	}
}

func BenchmarkCacheHit(b *testing.B) {
	c, repo, _ := fixture(b)
	writePolicy(b, filepath.Join(c.Home, "policy.yaml"), devicePolicy(b))
	first := lookup(b, c, repo)
	count := 0
	for _, l := range first.Policy.Layers {
		count += len(l.Rules)
	}
	if count != 200 {
		b.Fatalf("rules: %d", count)
	}
	samples := make([]time.Duration, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		start := b.Elapsed()
		r := lookup(b, c, repo)
		samples = append(samples, b.Elapsed()-start)
		if !r.Hit {
			b.Fatal("benchmark did not hit")
		}
	}
	slices.Sort(samples)
	p95 := samples[(len(samples)*95+99)/100-1]
	b.ReportMetric(float64(p95)/float64(time.Millisecond), "p95-ms")
	if p95 > 7*time.Millisecond {
		b.Fatalf("step 6 p95 %s exceeds 7 ms", p95)
	}
}

// guardFixture is a cache whose built-in layer blocks writes into the scope guard and carries
// the protected set of a device as that scope, with a user policy that allows every file write.
func guardFixture(tb testing.TB, guard []string) (*Cache, Repository) {
	tb.Helper()
	c, repo, _ := fixture(tb)
	builtin, err := policy.Parse([]byte("version: 1\nname: builtin\nrules:\n"+
		"  - {id: guard-files-write, when: {kind: file_write, path_any_in: guard, path_op: write}, then: blocked, final: true, reason: Protected.}\n"),
		policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		tb.Fatal(err)
	}
	if guard != nil {
		builtin.Scopes = map[string][]string{action.ScopeGuard: guard}
	}
	c.Builtin = builtin
	writePolicy(tb, filepath.Join(c.Home, "policy.yaml"),
		"version: 1\nname: acme\nmode: enforce\ndefaults:\n  file_write: {in_workspace: auto, elsewhere: auto}\n")
	return c, repo
}

// writeDecision binds c to the device's current protected set and evaluates a write.
func writeDecision(tb testing.TB, c *policy.Compiled, path string, guard ...string) schema.Decision {
	tb.Helper()
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	scopes, err := action.NewScopes(ctx, nil, guard)
	if err != nil {
		tb.Fatal(err)
	}
	if err := c.Bind(policy.Sets{Builtin: scopes, Paths: ctx}); err != nil {
		tb.Fatalf("Bind: %v", err)
	}
	exists := true
	return c.Evaluate(policy.Subject{
		Action: &action.Action{
			Kind: "file_write", Session: schema.Session{Mode: "interactive"},
			Paths: []schema.PathRef{{Path: path, Op: "write", Source: "tool", Exists: &exists}},
		},
		Now: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
	})
}

func TestCacheGuardScopeUnion(t *testing.T) {
	c, repo := guardFixture(t, []string{"/cached/**"})
	lookup(t, c, repo)
	loaded := lookup(t, c, repo)
	if !loaded.Hit {
		t.Fatal("expected the policy to be loaded from cache")
	}
	for _, path := range []string{"/cached/policy.yaml", "/current/hooks.json"} {
		if d := writeDecision(t, loaded.Policy, path, "/current/**"); d.Decision != "blocked" || d.RuleID != "builtin/guard-files-write" {
			t.Errorf("%s: %s by %s; want blocked by builtin/guard-files-write", path, d.Decision, d.RuleID)
		}
	}
	if d := writeDecision(t, loaded.Policy, "/other/main.go", "/current/**"); d.Decision != "auto" {
		t.Errorf("write outside both sets: %s by %s; want auto", d.Decision, d.RuleID)
	}
}

// TestCacheRoundTripGuardScope: the protected set that the built-in layer carries is embedded
// in the compiled policy as its scope guard and persisted, so the policy that a later lookup
// or the last-good path loads from the cache file blocks a write to the Guard home through
// it, bound to built-in scopes without any protected set (guard-runtime §10.1). The document
// of the caller is not changed, and a built-in layer without the set embeds none.
func TestCacheRoundTripGuardScope(t *testing.T) {
	guard := []string{"**/.secruna/**", "/home/alice/.secruna/**"}
	c, repo := guardFixture(t, guard)
	compiled, loaded := lookup(t, c, repo), lookup(t, c, repo)
	if compiled.Hit || !loaded.Hit {
		t.Fatalf("hits: %v then %v; want a compilation and then a load from the cache", compiled.Hit, loaded.Hit)
	}
	last, err := (&Cache{Home: c.Home, Version: c.Version}).LastGood(t.Context(), repo)
	if err != nil {
		t.Fatalf("LastGood: %v", err)
	}
	for name, p := range map[string]*policy.Compiled{"compiled": compiled.Policy, "loaded from the cache": loaded.Policy, "last good": last} {
		if got := p.Scopes[action.ScopeGuard]; !slices.Equal(got, guard) {
			t.Errorf("%s: scope guard = %v; want %v", name, got, guard)
		}
		if d := writeDecision(t, p, "/home/alice/.secruna/policy.yaml"); d.Decision != "blocked" || d.RuleID != "builtin/guard-files-write" {
			t.Errorf("%s: write to the Guard home: %s by %s; want blocked by builtin/guard-files-write", name, d.Decision, d.RuleID)
		}
		if d := writeDecision(t, p, "/home/alice/notes.txt"); d.Decision != "auto" {
			t.Errorf("%s: write elsewhere: %s by %s; want auto", name, d.Decision, d.RuleID)
		}
	}
	if got := c.Builtin.Scopes[action.ScopeGuard]; !slices.Equal(got, guard) {
		t.Errorf("the built-in document of the caller was changed: scope guard = %v", got)
	}

	bare, bareRepo := guardFixture(t, nil)
	if p := lookup(t, bare, bareRepo).Policy; len(p.Scopes[action.ScopeGuard]) != 0 {
		t.Errorf("a built-in layer without a protected set embedded %v", p.Scopes[action.ScopeGuard])
	}
}

// TestCacheStaleEntryWithoutGuardScope: an entry compiled before the protected set was embedded
// has no scope guard, and its inputs digest still matches, because the built-in layer is not an
// input of the digest. A lookup with the built-in layer of selfprotect.Embedded treats that entry
// as a miss on the warm and on the locked path, compiles again, and the result carries the set;
// the next lookup is a hit on the new entry.
func TestCacheStaleEntryWithoutGuardScope(t *testing.T) {
	c, repo := guardFixture(t, nil)
	stale := lookup(t, c, repo)
	if len(stale.Policy.Scopes[action.ScopeGuard]) != 0 {
		t.Fatalf("seed: the entry already carries a scope guard: %v", stale.Policy.Scopes[action.ScopeGuard])
	}
	host, err := selfprotect.DeviceHost("linux", "/home/alice", c.Home, nil)
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := selfprotect.Embedded(host)
	if err != nil {
		t.Fatal(err)
	}
	want := embedded.Scopes[action.ScopeGuard]
	if len(want) == 0 {
		t.Fatal("the embedded built-in layer has no scope guard")
	}
	c.Builtin = embedded
	fresh := lookup(t, c, repo)
	if fresh.Hit || fresh.InputsDigest != stale.InputsDigest {
		t.Fatalf("stale entry: hit %v, same digest %v; want a recompilation of the same inputs", fresh.Hit, fresh.InputsDigest == stale.InputsDigest)
	}
	if got := fresh.Policy.Scopes[action.ScopeGuard]; !slices.Equal(got, want) {
		t.Errorf("recompiled policy: scope guard = %v; want %v", got, want)
	}
	again := lookup(t, c, repo)
	if !again.Hit || !slices.Equal(again.Policy.Scopes[action.ScopeGuard], want) {
		t.Errorf("after the recompilation: hit %v, scope guard %v; want a hit carrying the set", again.Hit, again.Policy.Scopes[action.ScopeGuard])
	}
}

// TestCacheProtectedSetChanged: the protected set of a device can change without a change of the
// policy sources, for example after another guard apply, and the inputs digest stays the same.
// Lookup then compiles again instead of serving the old set, and Precompile does it ahead of the
// next lookup, which is a hit with the current set.
func TestCacheProtectedSetChanged(t *testing.T) {
	before, after := []string{"/before/**"}, []string{"/after/**"}
	for _, precompile := range []bool{false, true} {
		t.Run(fmt.Sprintf("precompile=%t", precompile), func(t *testing.T) {
			c, repo := guardFixture(t, before)
			seeded := lookup(t, c, repo)
			c.Builtin.Scopes = map[string][]string{action.ScopeGuard: after}
			if precompile {
				if err := c.Precompile(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
			}
			got := lookup(t, c, repo)
			if got.Hit != precompile || got.InputsDigest != seeded.InputsDigest {
				t.Errorf("hit %t, same digest %t; want hit %t for the same inputs", got.Hit, got.InputsDigest == seeded.InputsDigest, precompile)
			}
			if set := got.Policy.Scopes[action.ScopeGuard]; !slices.Equal(set, after) {
				t.Errorf("scope guard = %v; want %v", set, after)
			}
		})
	}
}
