// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// trustEvent is one guard.trusted or guard.untrusted event the store asked to log.
type trustEvent struct{ Type, Root, SHA string }

func newStore(t *testing.T) (state.TrustStore, *[]trustEvent) {
	t.Helper()
	events := &[]trustEvent{}
	return state.TrustStore{
		Home: t.TempDir(),
		Now:  func() time.Time { return time.Date(2026, 11, 20, 9, 12, 44, 31e6, time.UTC) },
		Log: func(_ context.Context, typ, root, sum string) error {
			*events = append(*events, trustEvent{typ, root, sum})
			return nil
		},
	}, events
}

// newRepo returns a normalised repository root holding .secruna/policy.yaml with content.
func newRepo(t *testing.T, content string) string {
	t.Helper()
	root, err := state.NormaliseRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writePolicy(t, root, content)
	return root
}

func writePolicy(t *testing.T, root, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ".secruna"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state.PolicyPath(root), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	repoV1 = "version: 1\nname: acme-repo\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches here.}\n"
	repoV2 = repoV1 + "#\n"
)

func trusted(t *testing.T, s state.TrustStore, root, sum string) bool {
	t.Helper()
	ok, err := s.Trusted(t.Context(), root, sum)
	if err != nil {
		t.Fatalf("Trusted: %v", err)
	}
	return ok
}

func TestTrustRootCaseMatchesHook(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	root := filepath.Join(t.TempDir(), "Acme")
	writePolicy(t, root, repoV1)
	if _, err := s.Trust(t.Context(), root, "", []byte(repoV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	// Action paths are case-folded on macOS and Windows, but not Linux.
	folded := strings.ToLower(root)
	want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	if got := trusted(t, s, folded, state.Digest([]byte(repoV1))); got != want {
		t.Fatalf("case-folded root trusted = %v, want %v", got, want)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if trusted(t, s, folded, state.Digest([]byte(repoV1))) {
		t.Fatal("an unreadable case variant inherited trust")
	}
	writePolicy(t, root, repoV1)
	if _, err := s.Trust(t.Context(), folded, "", []byte(repoV2), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	f, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantEntries := 2
	if want {
		wantEntries = 1
	}
	if len(f.Entries) != wantEntries {
		t.Fatalf("re-trust wrote %d entries, want %d", len(f.Entries), wantEntries)
	}
	if removed, err := s.Revoke(t.Context(), root); err != nil || !removed {
		t.Fatalf("revoke: %v, %v", removed, err)
	}
	if got := trusted(t, s, folded, state.Digest([]byte(repoV2))); got == want {
		t.Fatalf("case-folded root trusted after revoke = %v, want %v", got, !want)
	}
}

// TestTrustHashBinding: an entry trusts exactly its root and its hash; another hash of the same
// root is untrusted and logged once per new hash; another root with the same hash is untrusted.
func TestTrustHashBinding(t *testing.T) {
	t.Parallel()
	s, events := newStore(t)
	root := newRepo(t, repoV1)
	if _, err := s.Trust(t.Context(), root, "", []byte(repoV1), state.TrustLint{Warnings: 1}); err != nil {
		t.Fatal(err)
	}
	v1, v2, v3 := state.Digest([]byte(repoV1)), state.Digest([]byte(repoV2)), state.Digest([]byte(repoV2+"#\n"))
	if !trusted(t, s, root, v1) {
		t.Fatal("trusted hash refused")
	}
	if !trusted(t, s, root+string(filepath.Separator)+".", v1) {
		t.Fatal("the same root in another spelling refused")
	}
	for range 3 {
		if trusted(t, s, root, v2) {
			t.Fatal("changed file trusted")
		}
	}
	if trusted(t, s, root, v3) || trusted(t, s, newRepo(t, repoV1), v1) {
		t.Fatal("other hash or other root trusted")
	}
	want := []trustEvent{
		{state.EventTrusted, root, v1},
		{state.EventUntrusted, root, v2},
		{state.EventUntrusted, root, v3},
	}
	if diff := cmp.Diff(want, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	f, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantFile := state.TrustFile{Schema: state.TrustSchema, Entries: []state.TrustEntry{{
		RepoRoot: root, RepoRemote: "<local>", PolicySHA256: v1, TrustedAt: "2026-11-20T09:12:44.031Z", Lint: &state.TrustLint{Warnings: 1},
	}}}
	if diff := cmp.Diff(wantFile, f); diff != "" {
		t.Fatalf("trust.json (-want +got):\n%s", diff)
	}
	if err := schema.Validate(schema.TrustV1, []byte(mustRead(t, filepath.Join(s.Home, "state", "trust.json")))); err != nil {
		t.Fatalf("trust.json does not match trust-v1: %v", err)
	}
}

// TestTrustReTrust: trusting new content replaces the entry; the previous content is kept for
// the diff only while it is the trusted version.
func TestTrustReTrust(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	root := newRepo(t, repoV1)
	ctx := t.Context()
	if _, err := s.Trust(ctx, root, "", []byte(repoV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	entry, ok, err := s.Lookup(ctx, root)
	if err != nil || !ok {
		t.Fatalf("Lookup: %v %v", ok, err)
	}
	prev, ok, err := s.Previous(ctx, entry)
	if err != nil || !ok || string(prev) != repoV1 {
		t.Fatalf("Previous = %q %v %v", prev, ok, err)
	}
	if _, err := s.Trust(ctx, root, "github.com/acme/repo", []byte(repoV2), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	if trusted(t, s, root, state.Digest([]byte(repoV1))) || !trusted(t, s, root, state.Digest([]byte(repoV2))) {
		t.Fatal("re-trust did not move the binding to the new hash")
	}
	f, err := s.Load(ctx)
	if err != nil || len(f.Entries) != 1 || f.Entries[0].RepoRemote != "github.com/acme/repo" {
		t.Fatalf("entries = %+v, %v; want one", f.Entries, err)
	}
	if _, ok, _ := s.Previous(ctx, entry); ok {
		t.Fatal("the replaced version is still kept")
	}
}

// TestTrustRevoke: revoke removes the entry and logs guard.untrusted with its hash.
func TestTrustRevoke(t *testing.T) {
	t.Parallel()
	s, events := newStore(t)
	root := newRepo(t, repoV1)
	ctx := t.Context()
	if _, err := s.Trust(ctx, root, "", []byte(repoV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false} {
		found, err := s.Revoke(ctx, root)
		if err != nil || found != want {
			t.Fatalf("revoke %d = %v %v, want %v", i, found, err, want)
		}
	}
	if trusted(t, s, root, state.Digest([]byte(repoV1))) {
		t.Fatal("revoked policy still trusted")
	}
	sum := state.Digest([]byte(repoV1))
	want := []trustEvent{{state.EventTrusted, root, sum}, {state.EventUntrusted, root, sum}}
	if diff := cmp.Diff(want, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// TestTrustPrune: entries whose root no longer exists are removed; the others stay, sorted.
func TestTrustPrune(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	ctx := t.Context()
	if removed, err := s.Prune(ctx); err != nil || len(removed) != 0 {
		t.Fatalf("prune of an empty store = %v, %v", removed, err)
	}
	if _, err := s.Load(ctx); err != nil {
		t.Fatalf("store unreadable after an empty prune: %v", err)
	}
	gone, kept := newRepo(t, repoV1), newRepo(t, repoV2)
	for _, r := range []string{kept, gone} {
		data, _ := os.ReadFile(state.PolicyPath(r))
		if _, err := s.Trust(ctx, r, "", data, state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	removed, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{gone}, removed); diff != "" {
		t.Fatalf("pruned (-want +got):\n%s", diff)
	}
	f, err := s.Load(ctx)
	if err != nil || len(f.Entries) != 1 || f.Entries[0].RepoRoot != kept {
		t.Fatalf("entries after prune = %+v, %v", f.Entries, err)
	}
}

// markers returns the number of files below state/trust/untrusted of the store.
func markers(t *testing.T, s state.TrustStore) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(filepath.Join(s.Home, "state", "trust", "untrusted"), func(_ string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestTrustMarkersPruned: the markers that keep guard.untrusted at one event per hash go away
// with the trust decision they belong to: on trust, revoke and prune, for that root only. A
// hash that is untrusted again after a new decision is logged again.
func TestTrustMarkersPruned(t *testing.T) {
	t.Parallel()
	s, events := newStore(t)
	ctx := t.Context()
	root, other := newRepo(t, repoV1), newRepo(t, repoV1)
	v1, v2, v3 := state.Digest([]byte(repoV1)), state.Digest([]byte(repoV2)), state.Digest([]byte(repoV2+"#\n"))
	trust := func(r, content string) {
		t.Helper()
		if _, err := s.Trust(ctx, r, "", []byte(content), state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(r, sum string) {
		t.Helper()
		for range 2 {
			if trusted(t, s, r, sum) {
				t.Fatalf("%s is trusted", sum)
			}
		}
	}
	count := func(step string, want int) {
		t.Helper()
		if got := markers(t, s); got != want {
			t.Fatalf("%s: %d markers, want %d", step, got, want)
		}
	}
	// A marker of an earlier version: one file directly in the directory, naming no root.
	old := filepath.Join(s.Home, "state", "trust", "untrusted", strings.Repeat("0", 32))
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	trust(root, repoV1)
	trust(other, repoV1)
	count("trust removes a marker of no trusted root", 0)
	refuse(root, v2)
	refuse(root, v3)
	refuse(other, v2)
	count("changed files", 3)
	trust(root, repoV2)
	count("re-trust", 1)
	refuse(root, v3)
	count("changed after the re-trust", 2)
	if _, err := s.Revoke(ctx, root); err != nil {
		t.Fatal(err)
	}
	count("revoke", 1)
	if err := os.RemoveAll(other); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	count("prune", 0)
	want := []trustEvent{
		{state.EventTrusted, root, v1},
		{state.EventTrusted, other, v1},
		{state.EventUntrusted, root, v2},
		{state.EventUntrusted, root, v3},
		{state.EventUntrusted, other, v2},
		{state.EventTrusted, root, v2},
		{state.EventUntrusted, root, v3},
		{state.EventUntrusted, root, v2}, // the revoke
	}
	if diff := cmp.Diff(want, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// TestTrustStoreUnreadableIsAbsent: an unreadable trust store is treated as absent and logged
// (guard-runtime §9.2 state_unreadable): nothing is trusted, the hook does not fail, one
// guard.untrusted is logged per hash, and guard status still reports the store as unreadable.
func TestTrustStoreUnreadableIsAbsent(t *testing.T) {
	t.Parallel()
	root := newRepo(t, repoV1)
	sum := state.Digest([]byte(repoV1))
	valid := `{"schema":"secruna.trust/v1","entries":[{"repo_root":"` + root + `","repo_remote":"<local>","policy_sha256":"` + sum + `","trusted_at":"2026-11-20T09:12:44Z"}]}`
	for name, content := range map[string]string{
		"not json":     "{",
		"wrong schema": `{"schema":"secruna.trust/v2","entries":[]}`,
		"bad hash":     `{"schema":"secruna.trust/v1","entries":[{"repo_root":"` + root + `","repo_remote":"<local>","policy_sha256":"sha256:00","trusted_at":"2026-11-20T09:12:44Z"}]}`,
		"relative":     `{"schema":"secruna.trust/v1","entries":[{"repo_root":"repo","repo_remote":"<local>","policy_sha256":"` + sum + `","trusted_at":"2026-11-20T09:12:44Z"}]}`,
		"unknown key":  valid[:len(valid)-1] + `,"x":1}`,
		"trailing":     valid + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, events := newStore(t)
			writeTrustFile(t, s.Home, content)
			for range 3 {
				if ok, err := s.Trusted(t.Context(), root, sum); ok || err != nil {
					t.Fatalf("Trusted = %v, %v; want false and no error", ok, err)
				}
			}
			if diff := cmp.Diff([]trustEvent{{state.EventUntrusted, root, sum}}, *events); diff != "" {
				t.Fatalf("events (-want +got):\n%s", diff)
			}
			if _, err := s.RepoState(t.Context(), root); err == nil {
				t.Fatal("RepoState accepted an unreadable store")
			}
		})
	}
	s, _ := newStore(t)
	writeTrustFile(t, s.Home, valid)
	if !trusted(t, s, root, sum) {
		t.Fatal("the valid control document is not trusted")
	}
}

// TestTrustLogFailure: when the event cannot be logged after the store was written, the error
// says so (ErrTrustEvent) and the store holds what was written.
func TestTrustLogFailure(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	logErr := errors.New("event log not writable")
	s.Log = func(context.Context, string, string, string) error { return logErr }
	root := newRepo(t, repoV1)
	if _, err := s.Trust(t.Context(), root, "", []byte(repoV1), state.TrustLint{}); !errors.Is(err, state.ErrTrustEvent) || !errors.Is(err, logErr) {
		t.Fatalf("Trust = %v, want ErrTrustEvent wrapping the log error", err)
	}
	if e, found, err := s.Lookup(t.Context(), root); err != nil || !found || e.PolicySHA256 != state.Digest([]byte(repoV1)) {
		t.Fatalf("entry after a failed log: %+v %v %v", e, found, err)
	}
	found, err := s.Revoke(t.Context(), root)
	if !found || !errors.Is(err, state.ErrTrustEvent) || !errors.Is(err, logErr) {
		t.Fatalf("Revoke = %v, %v; want true and ErrTrustEvent", found, err)
	}
	if _, found, err := s.Lookup(t.Context(), root); err != nil || found {
		t.Fatalf("entry still present after revoke: %v %v", found, err)
	}
}

func writeTrustFile(t *testing.T, home, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "trust.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRepoState: the status of a repository's policy (US-3.18 row 1).
func TestRepoState(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	ctx := t.Context()
	empty, err := state.NormaliseRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := newRepo(t, repoV1)
	check := func(r, want string) {
		t.Helper()
		got, err := s.RepoState(ctx, r)
		if err != nil || got != want {
			t.Fatalf("RepoState = %q, %v; want %q", got, err, want)
		}
	}
	check(empty, state.RepoAbsent)
	check(root, state.RepoUntrusted)
	if state.RepoStateText(state.RepoUntrusted) != "repository policy present, not trusted" {
		t.Fatalf("text = %q", state.RepoStateText(state.RepoUntrusted))
	}
	if _, err := s.Trust(ctx, root, "", []byte(repoV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	check(root, state.RepoTrusted)
	writePolicy(t, root, repoV2)
	check(root, state.RepoUntrusted)
}

// cacheFor returns a policy cache with the trust store wired in as the hook wires it. The hook
// in this build sets no SystemPath: with systemPath empty the layers are the hook's; with it
// set the cache also reads a system layer, which the hook does not apply yet.
func cacheFor(t *testing.T, s state.TrustStore, systemPath string) *runtimecache.Cache {
	t.Helper()
	builtin, err := policy.Parse([]byte("version: 1\nname: builtin\n"), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	return &runtimecache.Cache{
		Home: s.Home, SystemPath: systemPath, Version: "0.1.0", Builtin: builtin,
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
		Now:    s.Now,
		Emit:   func(context.Context, runtimecache.ErrorEvent) error { return nil },
		Trusted: func(ctx context.Context, r runtimecache.Repository, sum string) (bool, error) {
			return s.Trusted(ctx, r.Root, sum)
		},
	}
}

func hasRepoLayer(c *policy.Compiled) bool {
	for _, l := range c.Layers {
		if l.Layer == policy.LayerRepo {
			return true
		}
	}
	return false
}

// TestRepositoryPolicyIgnoredUntilTrusted: acceptance criteria 1 and 2 (US-3.18 rows 1 and 2,
// guard-runtime §22 "Repository policy ignored until trusted").
func TestRepositoryPolicyIgnoredUntilTrusted(t *testing.T) {
	t.Parallel()
	s, events := newStore(t)
	root := newRepo(t, repoV1)
	c := cacheFor(t, s, "")
	lookup := func() *policy.Compiled {
		t.Helper()
		r, err := c.Lookup(t.Context(), runtimecache.Repository{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		return r.Policy
	}
	if hasRepoLayer(lookup()) {
		t.Fatal("criterion 1: a fresh clone's repository policy was applied")
	}
	if got, _ := s.RepoState(t.Context(), root); state.RepoStateText(got) != "repository policy present, not trusted" {
		t.Fatalf("criterion 1: status = %q", state.RepoStateText(got))
	}
	if _, err := s.Trust(t.Context(), root, "", []byte(repoV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	if !hasRepoLayer(lookup()) {
		t.Fatal("trusted repository policy not applied")
	}
	writePolicy(t, root, repoV1[:len(repoV1)-2]+"!\n") // one byte changed
	for range 3 {
		if hasRepoLayer(lookup()) {
			t.Fatal("criterion 2: a changed repository policy was applied")
		}
	}
	var untrusted int
	for _, e := range *events {
		if e.Type == state.EventUntrusted {
			untrusted++
		}
	}
	if untrusted != 1 {
		t.Fatalf("criterion 2: %d guard.untrusted events, want 1", untrusted)
	}
}

// TestNonRelaxableRelaxationHasNoEffect: acceptance criterion 3 (US-3.18 row 3). Even with its
// hash in the trust store, a repository policy that relaxes a higher rule not marked relaxable
// fails validation: the layer is ignored and the higher rule still decides. The higher rule is
// in a system layer (the user layer ranks below the repository layer and cannot be relaxed by
// it); the hook does not read the system layer yet, so this shows the cache with one.
func TestNonRelaxableRelaxationHasNoEffect(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t)
	system := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(system, []byte("version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: Org rule.}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relax := "version: 1\nname: acme-repo\nrules:\n  - {id: open, relaxes: no-fetch, when: {kind: net_fetch}, then: auto, reason: Relax.}\n"
	root := newRepo(t, relax)
	c := cacheFor(t, s, system)
	repo := runtimecache.Repository{Root: root}
	if _, err := c.Lookup(t.Context(), repo); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Trust(t.Context(), root, "", []byte(relax), state.TrustLint{Errors: 1}); err != nil {
		t.Fatal(err)
	}
	r, err := c.Lookup(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if !r.LastGood || hasRepoLayer(r.Policy) {
		t.Fatalf("relaxing layer took part: last good %v", r.LastGood)
	}
	if err := r.Policy.Bind(linuxDevice(t)); err != nil {
		t.Fatal(err)
	}
	d := r.Policy.Evaluate(policy.Subject{Action: &action.Action{Kind: "net_fetch", Session: schema.Session{Mode: "interactive"}}, Now: s.Now()})
	if policy.Decision(d.Decision) != policy.DecisionBlocked {
		t.Fatalf("decision = %s, want blocked", d.Decision)
	}
	// Without a last good policy the relaxation still has no effect: there is no policy.
	fresh, _ := newStore(t)
	writeTrustFile(t, fresh.Home, mustRead(t, filepath.Join(s.Home, "state", "trust.json")))
	if _, err := cacheFor(t, fresh, system).Lookup(t.Context(), repo); !errors.Is(err, runtimecache.ErrPolicyInvalid) {
		t.Fatalf("lookup without last good = %v, want ErrPolicyInvalid", err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func linuxDevice(tb testing.TB) policy.Sets {
	tb.Helper()
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	scopes, err := action.NewScopes(ctx, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return policy.Sets{Builtin: scopes, Paths: ctx}
}

// FuzzTrustFile: no content of trust.json panics the reader the hook's check uses; invalid content
// holds no entry, so it trusts nothing, and an accepted entry names an absolute root and a
// SHA-256 and survives a rewrite unchanged.
func FuzzTrustFile(f *testing.F) {
	f.Add([]byte(`{"schema":"secruna.trust/v1","entries":[]}`))
	f.Add([]byte(`{"schema":"secruna.trust/v1","entries":[{"repo_root":"/r","repo_remote":"<local>","policy_sha256":"sha256:` +
		strings.Repeat("0", 64) + `","trusted_at":"2026-11-20T09:12:44Z","lint":{"errors":0,"warnings":1}}]}`))
	f.Add([]byte("{"))
	f.Fuzz(func(t *testing.T, content []byte) {
		got, err := state.ParseTrustFile(content)
		if err != nil {
			if !errors.Is(err, state.ErrTrustStore) || len(got.Entries) != 0 {
				t.Fatalf("invalid content: %d entries, error %v", len(got.Entries), err)
			}
			return
		}
		for _, e := range got.Entries {
			if !filepath.IsAbs(e.RepoRoot) || len(e.PolicySHA256) != len("sha256:")+64 {
				t.Fatalf("accepted entry %+v", e)
			}
		}
		data, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		again, err := state.ParseTrustFile(data)
		if err != nil {
			t.Fatalf("a rewritten store is refused: %v", err)
		}
		if diff := cmp.Diff(got, again); diff != "" {
			t.Fatalf("a rewrite changed the store (-first +second):\n%s", diff)
		}
	})
}
