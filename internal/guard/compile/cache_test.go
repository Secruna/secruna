// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func debtCache(t *testing.T) (*Cache, Repository, *[]ErrorEvent) {
	t.Helper()
	builtin, err := policy.Parse([]byte("version: 1\nname: builtin\n"), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	events := &[]ErrorEvent{}
	c := &Cache{
		Home: t.TempDir(), Version: "0.1.0", Builtin: builtin,
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
		Now:    func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
		Emit:   func(_ context.Context, e ErrorEvent) error { *events = append(*events, e); return nil },
	}
	return c, Repository{Root: t.TempDir()}, events
}

func debtPolicy(t *testing.T, dir, content string) {
	t.Helper()
	debtFile(t, dir, "policy.yaml", content)
}

func debtFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// linuxDevice returns the sets of a Linux device with the home /home/alice and no workspace;
// policy.NewMatcher refuses sets without built-in scopes.
func linuxDevice(tb testing.TB) policy.Sets {
	tb.Helper()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}

	scopes, err := action.NewScopes(ctx, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}

	return policy.Sets{Builtin: scopes, Paths: ctx}
}

func debtLookup(t *testing.T, c *Cache, repo Repository) LookupResult {
	t.Helper()
	r, err := c.Lookup(t.Context(), repo)
	if err != nil || r.Policy == nil {
		t.Fatalf("lookup: policy present=%v, error=%v", r.Policy != nil, err)
	}
	return r
}

const debtBlockedPolicy = "version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: fetch, when: {kind: net_fetch}, then: blocked, relaxable_by: [user], reason: Local rule.}\n"

func TestCacheHitExceptionExpiry(t *testing.T) {
	c, repo, _ := debtCache(t)
	c.SystemPath = filepath.Join(t.TempDir(), "policy.yaml")
	debtPolicy(t, filepath.Dir(c.SystemPath), debtBlockedPolicy)
	debtFile(t, c.Home, "exceptions.yaml", `version: 1
name: exc-00000001
mode: enforce
exceptions:
  - {id: exc-00000002, relaxes: fetch, relaxes_layer: system, when: {kind: net_fetch}, then: ask, reason: Local exception., granted_at: "2026-11-26", expires: "2026-12-01"}
`)
	first := debtLookup(t, c, repo)
	if first.Hit || first.LastGood || len(first.Policy.Exceptions) != 1 {
		t.Fatal("exception fixture did not compile")
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want policy.Decision
		id   string
	}{
		{"valid", c.Now(), policy.DecisionAsk, "exc-00000002"},
		{"last day", time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC), policy.DecisionAsk, "exc-00000002"},
		{"expired", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), policy.DecisionBlocked, ""},
		{"no evaluation time", time.Time{}, policy.DecisionBlocked, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh := *c
			fresh.Now = func() time.Time { return tc.now }
			r := debtLookup(t, &fresh, repo)
			if !r.Hit || r.LastGood || r.InputsDigest != first.InputsDigest || r.Policy.PolicyHash != first.Policy.PolicyHash {
				t.Fatal("date changed the cache identity or bypassed the hit")
			}
			if err := r.Policy.Bind(linuxDevice(t)); err != nil {
				t.Fatal(err)
			}
			d := r.Policy.Evaluate(policy.Subject{
				Action: &action.Action{Kind: "net_fetch", Session: schema.Session{Mode: "interactive"}}, Now: tc.now,
			})
			if policy.Decision(d.Decision) != tc.want || d.ExceptionID != tc.id {
				t.Fatalf("decision=%s exception=%s; want %s %s", d.Decision, d.ExceptionID, tc.want, tc.id)
			}
		})
	}
}

func TestCacheTrustCallbackRejectsRepository(t *testing.T) {
	c, repo, events := debtCache(t)
	debtPolicy(t, c.Home, debtBlockedPolicy)
	baseline := debtLookup(t, c, repo)
	trusted, calls, expectedDigest := false, 0, ""
	c.Trusted = func(_ context.Context, got Repository, digest string) (bool, error) {
		calls++
		if got != repo || digest != expectedDigest {
			t.Fatal("trust callback received wrong repository or digest")
		}
		return trusted, nil
	}
	for _, content := range []string{"invalid repository document", "version: 1\nname: acme-repo\n"} {
		debtPolicy(t, filepath.Join(repo.Root, ".secruna"), content)
		expectedDigest = policy.Digest([]byte(content))
		r := debtLookup(t, c, repo)
		if !r.Hit || r.LastGood || r.InputsDigest != baseline.InputsDigest || r.Policy.PolicyHash != baseline.Policy.PolicyHash {
			t.Fatal("rejected repository changed the effective policy")
		}
		for _, layer := range r.Policy.Layers {
			if layer.Layer == policy.LayerRepo {
				t.Fatal("rejected repository layer retained")
			}
		}
	}
	trusted = true
	accepted := debtLookup(t, c, repo)
	if accepted.Hit || accepted.InputsDigest == baseline.InputsDigest || len(accepted.Policy.Layers) != len(baseline.Policy.Layers)+1 {
		t.Fatal("accepted repository was not compiled")
	}
	trusted = false
	revoked := debtLookup(t, c, repo)
	if !revoked.Hit || revoked.InputsDigest != baseline.InputsDigest || revoked.Policy.PolicyHash != baseline.Policy.PolicyHash {
		t.Fatal("revocation reused the trusted repository policy")
	}
	if calls != 4 || len(*events) != 0 {
		t.Fatalf("trust calls=%d events=%d; want 4, 0", calls, len(*events))
	}
}

func TestCacheLastGoodEventDigest(t *testing.T) {
	c, repo, events := debtCache(t)
	debtPolicy(t, c.Home, debtBlockedPolicy)
	good := debtLookup(t, c, repo)
	var want []ErrorEvent
	previousDigest := good.InputsDigest
	for _, invalid := range []string{"version: [invalid]\n", "version: 2\n"} {
		debtPolicy(t, c.Home, invalid)
		for i := range 10 {
			fresh := *c
			r := debtLookup(t, &fresh, repo)
			if !r.LastGood || r.Hit || r.FailureKind != "policy_invalid" || r.Policy.PolicyHash != good.Policy.PolicyHash {
				t.Fatal("invalid policy did not return last good")
			}
			if i == 0 {
				if r.InputsDigest == "" || r.InputsDigest == previousDigest {
					t.Fatal("changed invalid input did not produce a distinct digest")
				}
				want = append(want, ErrorEvent{Type: "guard.error", Code: "policy.invalid", InputsDigest: r.InputsDigest})
				previousDigest = r.InputsDigest
			} else if r.InputsDigest != previousDigest {
				t.Fatal("unchanged invalid input changed digest")
			}
			if diff := cmp.Diff(want, *events); diff != "" {
				t.Fatalf("events (-want +got):\n%s", diff)
			}
		}
	}
}

func TestCacheEvictionDeletesFile(t *testing.T) {
	c, repo, _ := debtCache(t)
	var hashes []string
	for i := range 64 {
		debtPolicy(t, c.Home, debtBlockedPolicy+fmt.Sprintf("# revision %d\n", i))
		hashes = append(hashes, debtLookup(t, c, repo).Policy.PolicyHash)
	}
	debtPolicy(t, c.Home, debtBlockedPolicy+"# revision 0\n")
	if !debtLookup(t, c, repo).Hit {
		t.Fatal("oldest entry disappeared before eviction")
	}
	debtPolicy(t, c.Home, debtBlockedPolicy+"# revision 64\n")
	hashes = append(hashes, debtLookup(t, c, repo).Policy.PolicyHash)
	for i, hash := range hashes {
		path := filepath.Join(c.Home, "state", "compiled", strings.TrimPrefix(hash, "sha256:")+".json")
		_, err := os.Stat(path)
		if i == 1 {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("evicted compiled file remains: stat error=%v", err)
			}
		} else if err != nil {
			t.Fatalf("retained compiled file %d missing: %v", i, err)
		}
	}
}

// TestCacheUncheckedDowngrade verifies C.6 through the compatibility API: an
// unchecked classification cannot become a compiled entry, even with last_good.
func TestCacheUncheckedDowngrade(t *testing.T) {
	for _, layer := range []string{"user", "repo"} {
		for _, check := range []string{"nil", "error", "zero-engine"} {
			for _, previous := range []bool{false, true} {
				name := layer + "/" + check + "/cold"
				if previous {
					name = layer + "/" + check + "/last-good"
				}
				t.Run(name, func(t *testing.T) {
					c, repo, events := debtCache(t)
					var good LookupResult
					if previous {
						var err error
						good, err = c.Lookup(t.Context(), repo)
						if err != nil || good.Policy == nil {
							t.Fatalf("seed last_good: %v", err)
						}
					}
					text := "version: 1\nname: acme\nmode: enforce\n"
					if check == "zero-engine" {
						c.Engine = policy.Engine{}
					} else {
						text += "classify:\n  - {program: acme-publish, class: local}\n"
					}
					if check == "error" {
						c.Downgrades = func(policy.LayerClassify) ([]string, error) { return nil, errors.New("table unavailable") }
					}
					dir := c.Home
					if layer == "repo" {
						dir = filepath.Join(repo.Root, ".secruna")
						c.Trusted = func(_ context.Context, _ Repository, digest string) (bool, error) {
							return digest == policy.Digest([]byte(text)), nil
						}
					}
					debtPolicy(t, dir, text)
					for range 10 {
						r, err := c.Lookup(t.Context(), repo)
						if previous {
							if err != nil || !r.LastGood || r.Policy == nil {
								t.Fatalf("fallback: last_good=%v, error=%v", r.LastGood, err)
							}
							if r.Policy.PolicyHash != good.Policy.PolicyHash || len(r.Policy.Classify) != 0 {
								t.Fatal("unchecked classification replaced last_good")
							}
						} else if !errors.Is(err, ErrPolicyInvalid) || r.Policy != nil {
							t.Fatalf("cold lookup: policy present=%v, error=%v", r.Policy != nil, err)
						}
						if r.Hit || r.FailureKind != "policy_invalid" {
							t.Fatalf("unchecked input cached: hit=%v, failure=%s", r.Hit, r.FailureKind)
						}
						want := []ErrorEvent{{Type: "guard.error", Code: "policy.invalid", InputsDigest: r.InputsDigest}}
						if diff := cmp.Diff(want, *events); diff != "" {
							t.Fatalf("events (-want +got):\n%s", diff)
						}
					}
				})
			}
		}
	}
}

// TestCacheRejectsCheckedDowngrade models a binary table that classifies the
// custom program as publish. C.6 removes its unpermitted downgrade on a cache hit.
func TestCacheRejectsCheckedDowngrade(t *testing.T) {
	c, repo, events := debtCache(t)
	calls := 0
	c.Downgrades = func(entry policy.LayerClassify) ([]string, error) {
		calls++
		if entry.Layer != policy.LayerUser || entry.Entry.Class != "local" {
			t.Fatal("unexpected classification supplied to check")
		}
		return []string{"acme.publish"}, nil
	}
	debtPolicy(t, c.Home, "version: 1\nname: acme\nmode: enforce\nclassify:\n  - {program: acme-publish, class: local}\n")
	for _, hit := range []bool{false, true} {
		r, err := c.Lookup(t.Context(), repo)
		if err != nil || r.Policy == nil {
			t.Fatalf("checked classification: %v", err)
		}
		if r.Hit != hit || r.LastGood || len(r.Policy.Classify) != 0 {
			t.Fatal("unpermitted downgrade retained or lookup did not use expected cache path")
		}
	}
	if calls != 1 || len(*events) != 0 {
		t.Fatalf("check calls=%d, events=%d; want 1, 0", calls, len(*events))
	}
}

// TestCacheBuiltinDowngradeValidation verifies that the validator rejects a
// known built-in downgrade even when a caller supplies a permissive check.
func TestCacheBuiltinDowngradeValidation(t *testing.T) {
	c, repo, _ := debtCache(t)
	calls := 0
	c.Downgrades = func(policy.LayerClassify) ([]string, error) {
		calls++
		return nil, nil
	}
	debtPolicy(t, c.Home, "version: 1\nname: acme\nmode: enforce\nclassify:\n  - {program: git, subcommand: push, class: local}\n")
	r, err := c.Lookup(t.Context(), repo)
	if !errors.Is(err, ErrPolicyInvalid) || r.Policy != nil || calls != 0 {
		t.Fatalf("built-in downgrade: error=%v, policy present=%v, check calls=%d", err, r.Policy != nil, calls)
	}
}
