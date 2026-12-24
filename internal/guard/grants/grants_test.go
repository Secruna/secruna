// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package grants_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// t0 is the origin of the test clock.
func t0() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) }

// clock is an injected clock.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }

// events records the events of a store.
type events struct {
	mu   sync.Mutex
	list []string
}

func (e *events) log(_ context.Context, typ string, rec grants.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, typ+" "+rec.DecisionRef)
	return nil
}

func (e *events) got() []string { e.mu.Lock(); defer e.mu.Unlock(); return slices.Clone(e.list) }

func newStore(t *testing.T) (grants.Store, *clock, *events) {
	t.Helper()
	c, ev := &clock{now: t0()}, &events{}
	return grants.Store{Home: t.TempDir(), Now: c.Now, Log: ev.log}, c, ev
}

// baseAction is the shell action of the US-3.4 Codex example.
func baseAction() action.Action {
	return action.Action{
		Client: "codex", Kind: "shell", NativeTool: "shell",
		InputSHA256: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		CWD:         "/home/alice/src/billing", Repo: action.Repo{Remote: "example.com/acme/billing"},
		Session: schema.Session{Mode: "interactive"},
	}
}

func fingerprint(t *testing.T, a action.Action) string {
	t.Helper()
	f, err := action.Fingerprint(a)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const rule = "org/prod-deploy"

// marshal encodes a record as the store writes it.
func marshal(t *testing.T, rec grants.Record) []byte {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// approved creates a pending decision for (f, rule) and approves it.
func approved(t *testing.T, s grants.Store, f string) string {
	t.Helper()
	did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: f, RuleID: rule, Summary: "kubectl apply -f deploy.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.Pending(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	return did
}

func TestKey(t *testing.T) {
	t.Parallel()
	// printf 'F\nR' | shasum -a 256
	if got, want := grants.Key("F", "R"), "d1a7c2ffd97c2465d2f0a2b39262c64f"; got != want {
		t.Fatalf("Key = %q, want %q", got, want)
	}
}

func TestDecisionIDFormatAndCollision(t *testing.T) {
	t.Parallel()
	s, _, _ := newStore(t)
	// Two reads of the same bytes collide; the third differs.
	// Each attempt reads 4 bytes.
	same := bytes.Repeat([]byte{0}, 4)
	s.Rand = bytes.NewReader(slices.Concat(same, same, bytes.Repeat([]byte{0xff}, 4)))
	first, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: rule})
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:bb", RuleID: rule})
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !grants.ValidDecisionID(first) || !grants.ValidDecisionID(second) {
		t.Fatalf("ids %q, %q: want two distinct valid ids", first, second)
	}
	if rec, err := s.Pending(t.Context(), first); err != nil || rec.ActionFingerprint != "sha256:aa" {
		t.Fatalf("first pending overwritten: %+v, %v", rec, err)
	}

	// A source that always collides fails closed after its retries.
	s.Rand = bytes.NewReader(bytes.Repeat([]byte{0}, 1024))
	if _, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:cc", RuleID: rule}); err == nil {
		t.Fatal("CreatePending succeeded although every id collided")
	}

	for _, bad := range []string{"", "d_", "d_abc12", "d_abc1234", "D_ABC123", "d_abc12u", "d_../x1", "x_abc123"} {
		if grants.ValidDecisionID(bad) {
			t.Errorf("ValidDecisionID(%q) = true", bad)
		}
	}
}

func TestCreatePendingRecord(t *testing.T) {
	t.Parallel()
	s, _, ev := newStore(t)
	if _, err := s.CreatePending(t.Context(), grants.Record{RuleID: rule}); err == nil {
		t.Fatal("pending decision without a fingerprint accepted")
	}
	f := fingerprint(t, baseAction())
	did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: f, RuleID: rule, Client: "codex"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.Pending(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	want := grants.Record{DecisionRef: did, GrantKey: grants.Key(f, rule), ActionFingerprint: f, RuleID: rule, Client: "codex", CreatedAt: t0(), ExpiresAt: t0().Add(300 * time.Second)}
	if diff := cmp.Diff(want, rec); diff != "" {
		t.Fatalf("pending record (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{grants.EventCreated + " " + did}, ev.got()); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	info, err := os.Stat(filepath.Join(s.Home, "state", "grants", "pending"))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("pending directory: %v, %v", info, err)
	}
}

// TestKeyBinding is acceptance criterion 2: a grant is not consumed by an action whose command,
// working directory, repository, session mode or deciding rule differs.
func TestKeyBinding(t *testing.T) {
	t.Parallel()
	variants := []struct {
		name   string
		mutate func(*action.Action)
		rule   string
	}{
		{name: "command", mutate: func(a *action.Action) {
			a.InputSHA256 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
		}},
		{name: "working directory", mutate: func(a *action.Action) { a.CWD = "/home/alice/src/other" }},
		{name: "repository", mutate: func(a *action.Action) { a.Repo.Remote = "example.com/acme/other" }},
		{name: "session mode", mutate: func(a *action.Action) { a.Session.Mode = "unattended" }},
		{name: "deciding rule", rule: "org/other-rule"},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := newStore(t)
			base := fingerprint(t, baseAction())
			approved(t, s, base)

			other, otherRule := baseAction(), rule
			if v.mutate != nil {
				v.mutate(&other)
			}
			if v.rule != "" {
				otherRule = v.rule
			}
			ok, err := s.Consume(t.Context(), fingerprint(t, other), otherRule, "evt_other")
			if err != nil || ok {
				t.Fatalf("differing %s consumed the grant: %v, %v", v.name, ok, err)
			}
			if ok, err := s.Consume(t.Context(), base, rule, "evt_same"); err != nil || !ok {
				t.Fatalf("the identical action did not consume the grant: %v, %v", ok, err)
			}
		})
	}
}

func TestConsumeOnce(t *testing.T) {
	t.Parallel()
	s, _, ev := newStore(t)
	f := fingerprint(t, baseAction())
	did := approved(t, s, f)
	if ok, err := s.Consume(t.Context(), f, rule, "evt_1"); err != nil || !ok {
		t.Fatalf("first Consume = %v, %v", ok, err)
	}
	if ok, err := s.Consume(t.Context(), f, rule, "evt_2"); err != nil || ok {
		t.Fatalf("second Consume = %v, %v; want false", ok, err)
	}
	if _, err := os.Stat(filepath.Join(s.Home, "state", "grants", "consumed", grants.Key(f, rule)+".evt_1.json")); err != nil {
		t.Fatalf("consumed file: %v", err)
	}
	want := []string{grants.EventCreated + " " + did, grants.EventConsumed + " " + did}
	if diff := cmp.Diff(want, ev.got()); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	if _, err := s.Pending(t.Context(), did); err == nil {
		t.Fatal("pending decision kept after approval")
	}
}

func TestConsumeFailsClosed(t *testing.T) {
	t.Parallel()
	s, _, _ := newStore(t)
	f := fingerprint(t, baseAction())
	approved(t, s, f)
	if ok, err := s.Consume(t.Context(), f, rule, "../evt"); err == nil || ok {
		t.Fatalf("Consume with an unsafe event id = %v, %v", ok, err)
	}
	path := filepath.Join(s.Home, "state", "grants", "granted", grants.Key(f, rule)+".json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Consume(t.Context(), f, rule, "evt_1"); err == nil || ok {
		t.Fatalf("Consume of a corrupt grant = %v, %v", ok, err)
	}
}

// TestExpiry is acceptance criterion 4 at the store level: 300 s bound both the pending
// decision and the grant; an expired pending decision is deleted and reported.
func TestExpiry(t *testing.T) {
	t.Parallel()
	t.Run("pending decision", func(t *testing.T) {
		t.Parallel()
		s, c, ev := newStore(t)
		did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: rule})
		if err != nil {
			t.Fatal(err)
		}
		c.Add(300 * time.Second)
		if _, err := s.Pending(t.Context(), did); !errors.Is(err, grants.ErrExpired) {
			t.Fatalf("Pending after 300 s = %v, want ErrExpired", err)
		}
		if _, err := s.Pending(t.Context(), did); !errors.Is(err, grants.ErrNoPending) {
			t.Fatalf("Pending after expiry = %v, want ErrNoPending", err)
		}
		want := []string{grants.EventCreated + " " + did, grants.EventExpired + " " + did}
		if diff := cmp.Diff(want, ev.got()); diff != "" {
			t.Fatalf("events (-want +got):\n%s", diff)
		}
	})
	t.Run("pending decision expires while being approved", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: rule})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := s.Pending(t.Context(), did)
		if err != nil {
			t.Fatal(err)
		}
		c.Add(301 * time.Second)
		if err := s.Approve(t.Context(), rec); !errors.Is(err, grants.ErrExpired) {
			t.Fatalf("Approve after expiry = %v, want ErrExpired", err)
		}
		if ok, _ := s.Consume(t.Context(), "sha256:aa", rule, "evt_1"); ok {
			t.Fatal("grant written for an expired decision")
		}
	})
	t.Run("grant", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		f := fingerprint(t, baseAction())
		approved(t, s, f)
		c.Add(300 * time.Second)
		if ok, err := s.Consume(t.Context(), f, rule, "evt_1"); err != nil || ok {
			t.Fatalf("Consume of a 300 s old grant = %v, %v", ok, err)
		}
	})
}

// TestApproveClaimsDecisionOnce: two approvers who loaded the same pending decision yield one
// grant; the second, confirmed after the first grant was consumed, writes none.
func TestApproveClaimsDecisionOnce(t *testing.T) {
	t.Parallel()
	s, _, _ := newStore(t)
	did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: rule})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Pending(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Pending(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(t.Context(), second); err != nil {
		t.Fatalf("first Approve = %v", err)
	}
	if ok, err := s.Consume(t.Context(), "sha256:aa", rule, "evt_1"); err != nil || !ok {
		t.Fatalf("Consume = %v, %v", ok, err)
	}
	if err := s.Approve(t.Context(), first); !errors.Is(err, grants.ErrNoPending) {
		t.Fatalf("second Approve = %v, want ErrNoPending", err)
	}
	if ok, _ := s.Consume(t.Context(), "sha256:aa", rule, "evt_2"); ok {
		t.Fatal("one decision yielded two grants")
	}
}

// writePending writes raw as the pending decision d_abc123 of s.
func writePending(t *testing.T, s grants.Store, raw string) {
	t.Helper()
	dir := filepath.Join(s.Home, "state", "grants", "pending")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d_abc123.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPendingLifetimeBounded: a pending decision lives at most 300 s from its creation,
// whatever expires_at its file names; a creation time in the future or absent is refused.
func TestPendingLifetimeBounded(t *testing.T) {
	t.Parallel()
	const far = `{"decision_ref":"d_abc123","action_fingerprint":"sha256:aa","rule_id":"` + rule +
		`","created_at":"2026-11-20T09:00:00Z","expires_at":"2999-01-01T00:00:00Z"}`
	t.Run("expires_at beyond 300 s is clamped", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		writePending(t, s, far)
		c.Add(10 * time.Second)
		rec, err := s.Pending(t.Context(), "d_abc123")
		if err != nil {
			t.Fatal(err)
		}
		if want := t0().Add(grants.Validity); !rec.ExpiresAt.Equal(want) {
			t.Fatalf("ExpiresAt = %v, want %v", rec.ExpiresAt, want)
		}
	})
	t.Run("refused after 300 s", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		writePending(t, s, far)
		c.Add(grants.Validity)
		if _, err := s.Pending(t.Context(), "d_abc123"); !errors.Is(err, grants.ErrExpired) {
			t.Fatalf("Pending = %v, want ErrExpired", err)
		}
	})
	t.Run("Approve refuses a record past 300 s", func(t *testing.T) {
		t.Parallel()
		s, c, _ := newStore(t)
		writePending(t, s, far)
		rec := grants.Record{
			DecisionRef: "d_abc123", ActionFingerprint: "sha256:aa", RuleID: rule,
			CreatedAt: t0(), ExpiresAt: time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		c.Add(grants.Validity + time.Second)
		if err := s.Approve(t.Context(), rec); !errors.Is(err, grants.ErrExpired) {
			t.Fatalf("Approve = %v, want ErrExpired", err)
		}
	})
	for name, raw := range map[string]string{
		"created_at absent": `{"decision_ref":"d_abc123","action_fingerprint":"sha256:aa","rule_id":"r","expires_at":"2999-01-01T00:00:00Z"}`,
		"created_at in the future": `{"decision_ref":"d_abc123","action_fingerprint":"sha256:aa","rule_id":"r",` +
			`"created_at":"2026-11-20T09:04:00Z","expires_at":"2026-11-20T09:09:00Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := newStore(t)
			writePending(t, s, raw)
			if rec, err := s.Pending(t.Context(), "d_abc123"); err == nil {
				t.Fatalf("Pending accepted %+v", rec)
			}
		})
	}
}

func TestPrune(t *testing.T) {
	t.Parallel()
	s, c, ev := newStore(t)
	f := fingerprint(t, baseAction())
	approved(t, s, f)
	if ok, err := s.Consume(t.Context(), f, rule, "evt_old"); err != nil || !ok {
		t.Fatalf("Consume = %v, %v", ok, err)
	}
	consumed := filepath.Join(s.Home, "state", "grants", "consumed")
	old := filepath.Join(consumed, grants.Key(f, rule)+".evt_old.json")
	if err := os.Chtimes(old, t0(), t0()); err != nil {
		t.Fatal(err)
	}
	recent := filepath.Join(consumed, grants.Key(f, rule)+".evt_new.json")
	if err := os.WriteFile(recent, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(recent, t0().Add(6*24*time.Hour), t0().Add(6*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	other := fingerprint(t, action.Action{Client: "codex", Kind: "shell", CWD: "/x", Session: schema.Session{Mode: "interactive"}})
	grantDID := approved(t, s, other)
	pendingDID, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: rule})
	if err != nil {
		t.Fatal(err)
	}

	c.Add(7*24*time.Hour + time.Second)
	if err := s.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("consumed grant older than 7 days kept: %v", err)
	}
	if _, err := os.Stat(recent); err != nil {
		t.Fatalf("consumed grant younger than 7 days pruned: %v", err)
	}
	if ok, _ := s.Consume(t.Context(), other, rule, "evt_late"); ok {
		t.Fatal("expired grant survived pruning")
	}
	got := ev.got()
	for _, want := range []string{grants.EventExpired + " " + grantDID, grants.EventExpired + " " + pendingDID} {
		if !slices.Contains(got, want) {
			t.Errorf("events %v lack %q", got, want)
		}
	}
	entries, err := os.ReadDir(filepath.Join(s.Home, "state", "grants", "pending"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("pending after prune: %v, %v", entries, err)
	}
}

// FuzzPendingRecord feeds arbitrary bytes as a pending decision file: loading and approving it
// never panics, a record is accepted only with its own id, a fingerprint and a rule id, and the
// grant lands at the path of its fingerprint and rule whatever grant_key the file names.
func FuzzPendingRecord(f *testing.F) {
	f.Add([]byte(`{"decision_ref":"d_abc123","action_fingerprint":"sha256:aa","rule_id":"r","created_at":"2026-11-20T08:59:00Z","expires_at":"2026-11-20T09:04:00Z"}`))
	f.Add([]byte(`{"decision_ref":"d_abc123","action_fingerprint":"sha256:aa","rule_id":"r","expires_at":"2026-11-20T09:05:00Z"}`))
	f.Add([]byte(`{"decision_ref":"d_abc123","grant_key":"../../x","action_fingerprint":"a","rule_id":"r","created_at":"2026-11-20T09:00:00Z","expires_at":"2999-01-01T00:00:00Z"}`))
	f.Add([]byte(`{not json`))
	// One home for all inputs, emptied before each: a directory per input dominates the run time.
	s := grants.Store{Home: f.TempDir(), Now: t0}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if err := os.RemoveAll(filepath.Join(s.Home, "state")); err != nil {
			t.Fatal(err)
		}
		writePending(t, s, string(raw))
		rec, err := s.Pending(t.Context(), "d_abc123")
		if err != nil {
			return
		}
		if rec.DecisionRef != "d_abc123" || rec.ActionFingerprint == "" || rec.RuleID == "" {
			t.Fatalf("accepted an incomplete record: %+v", rec)
		}
		if now := s.Now(); rec.CreatedAt.After(now) || !now.Before(rec.CreatedAt.Add(grants.Validity)) ||
			rec.ExpiresAt.After(rec.CreatedAt.Add(grants.Validity)) {
			t.Fatalf("accepted a record outside 300 s of its creation: %+v", rec)
		}
		if err := s.Approve(t.Context(), rec); err != nil {
			t.Fatalf("Approve of an accepted record: %v", err)
		}
		entries, err := os.ReadDir(filepath.Join(s.Home, "state", "grants", "granted"))
		if err != nil || len(entries) != 1 || entries[0].Name() != grants.Key(rec.ActionFingerprint, rec.RuleID)+".json" {
			t.Fatalf("grant not at the path of its fingerprint and rule: %v, %v", entries, err)
		}
	})
}
