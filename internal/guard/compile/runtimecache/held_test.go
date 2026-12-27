// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package runtimecache

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	heldOrg    = "org_00000000000000000000000001"
	heldDevice = "dev_00000000000000000000000001"
	orgPolicy  = "version: 1\nname: acme\nmode: observe\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: Org rule.}\n"
)

// heldCase is what one held-bundle fixture varies: the signing key, the organisation of the bundle, a byte
// flipped after signing, and whether the device record is written.
type heldCase struct {
	seed     byte
	org      string
	tamper   bool
	noDevice bool
}

// writeHeld enrols home (control/device.json pins the key of seed 1) and writes a signed bundle whose only stage
// puts the organisation document in enforce, and a signed membership without teams.
func writeHeld(tb testing.TB, home string, c heldCase) *Held {
	tb.Helper()
	pinned := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	pub, _ := pinned.Public().(ed25519.PublicKey)
	keyset := `{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` +
		base64.StdEncoding.EncodeToString(pub) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}`
	signer, err := sign.NewEd25519Signer("acme-bundle-1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{cmpOr(c.seed, 1)}, ed25519.SeedSize)))
	if err != nil {
		tb.Fatal(err)
	}
	seal := func(payloadType string, v any) []byte {
		payload, err := json.Marshal(v)
		if err != nil {
			tb.Fatal(err)
		}
		env, err := sign.Seal(tb.Context(), signer, payloadType, payload)
		if err != nil {
			tb.Fatal(err)
		}
		return env
	}
	org := c.org
	if org == "" {
		org = heldOrg
	}
	b := seal(bundle.BundlePayloadType, &bundle.Bundle{
		Schema: bundle.BundleSchema, OrgID: org, BundleVersion: 7, CreatedAt: "2026-11-25T10:00:00.000Z", PolicyLanguage: 1,
		PublishedBy: "usr_00000000000000000000000001", ChangeComment: "Org deny rule.", MinGuardVersion: "0.1.0", ApproverGroups: []string{},
		Documents: []bundle.Document{{ID: "pv_00000000000000000000000001", PolicyID: "pol_00000000000000000000000001", Kind: "org", Version: 1, SHA256: policy.Digest([]byte(orgPolicy)), Content: orgPolicy}},
		Rollout:   []bundle.Stage{{Teams: bundle.Teams{All: true}, OrgPolicy: "pv_00000000000000000000000001", Overlays: map[string]string{}, Mode: "enforce"}},
	})
	if c.tamper {
		// The payload is base64 inside the envelope: swap one character of it for another valid one.
		i := bytes.Index(b, []byte(`"payload":"`)) + len(`"payload":"`) + 40
		b[i] = map[bool]byte{true: 'B', false: 'A'}[b[i] == 'A']
	}
	m := seal(bundle.MembershipPayloadType, &bundle.Membership{
		Schema: bundle.MembershipSchema, OrgID: heldOrg, DeviceID: heldDevice, UserID: "usr_00000000000000000000000001",
		Settings: bundle.Settings{PolicyFetchIntervalS: 300, MaxUploadDetail: "minimal", MinGuardVersion: "0.1.0"},
		Teams:    []bundle.Team{}, IssuedAt: "2026-11-25T10:00:00.000Z", ValidUntil: "2026-12-25T10:00:00.000Z", BundleVersion: 7,
	})
	files := map[string][]byte{"bundle.dsse.json": b, "membership.dsse.json": m}
	if !c.noDevice {
		files["device.json"] = []byte(`{"schema":"secruna.device/v1","device_id":"` + heldDevice + `","org_id":"` + heldOrg + `","keyset":` + keyset + `}`)
	}
	for name, data := range files {
		writePolicy(tb, filepath.Join(home, "control", name), string(data))
	}
	keys, err := sign.LoadKeySet([]byte(keyset))
	if err != nil {
		tb.Fatal(err)
	}
	identity := bundle.Identity{OrgID: heldOrg, DeviceID: heldDevice, GuardVersion: "0.1.0"}
	br, rejection := bundle.Verify(b, bundle.BundlePayloadType, keys, nil, identity, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if rejection != "" || c.noDevice {
		if !c.tamper && c.seed == 0 && c.org == "" && !c.noDevice {
			tb.Fatalf("valid fixture rejected: %s", rejection)
		}
		return nil
	}
	mr, rejection := bundle.Verify(m, bundle.MembershipPayloadType, keys, nil, identity, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if rejection != "" {
		tb.Fatal(rejection)
	}
	return &Held{
		Bundle: policy.Digest(br.Payload), Membership: policy.Digest(mr.Payload), Version: 7, Mode: policy.ModeEnforce,
		Docs: []policy.Input{{Data: []byte(orgPolicy), File: "pv_00000000000000000000000001", Layer: policy.LayerOrg}},
	}
}

func cmpOr(a, b byte) byte {
	if a != 0 {
		return a
	}
	return b
}

// evaluate returns the decision and the rule of a net_fetch call under c.
func evaluate(tb testing.TB, c *policy.Compiled) (policy.Decision, string) {
	tb.Helper()
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	scopes, err := action.NewScopes(ctx, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if err := c.Bind(policy.Sets{Builtin: scopes, Paths: ctx}); err != nil {
		tb.Fatal(err)
	}
	r := c.Evaluate(policy.Subject{
		Action: &action.Action{Kind: "net_fetch", Session: schema.Session{Mode: "interactive"}},
		Now:    time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
	})
	return policy.Decision(r.Decision), r.RuleID
}

// TestHeldBundleDecides: the organisation document of the verified held bundle is a layer of the effective
// policy and its digest is an input of the cache key (guard-runtime §2.3). The user layer alone asks; with the
// held bundle the organisation rule blocks, in the stage mode, and the entry is cached under another digest.
func TestHeldBundleDecides(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
	local := lookup(t, c, repo)
	if d, rule := evaluate(t, local.Policy); d != policy.DecisionAsk || rule != "user/fetch" {
		t.Fatalf("without a bundle: %s by %s", d, rule)
	}
	verified := writeHeld(t, c.Home, heldCase{})
	if err := c.Precompile(t.Context(), verified); err != nil {
		t.Fatal(err)
	}
	held := lookup(t, c, repo)
	if !held.Hit || held.InputsDigest == local.InputsDigest {
		t.Fatalf("the held bundle is not an input of the cache key: %+v", held)
	}
	if d, rule := evaluate(t, held.Policy); d != policy.DecisionBlocked || rule != "org/no-fetch" {
		t.Fatalf("with the held bundle: %s by %s, want blocked by org/no-fetch", d, rule)
	}
	if held.Policy.TopLayer != policy.LayerOrg || held.Policy.PolicyMode != policy.ModeEnforce {
		t.Fatalf("top layer %q in mode %q, want org in the stage mode enforce", held.Policy.TopLayer, held.Policy.PolicyMode)
	}
	if again := lookup(t, c, repo); !again.Hit || again.InputsDigest != held.InputsDigest {
		t.Fatalf("unchanged held bundle missed: %+v", again)
	}
}

// TestHeldWarmHitWithoutLock: the lock-free warm hit (guard-runtime §2.3) reads the held reference of the index
// first, so with a held bundle it serves the policy compiled from that stage while another process holds the
// cache lock. An index that does not yet record the context's root still needs the lock to record it.
func TestHeldWarmHitWithoutLock(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
	local := lookup(t, c, repo)
	if err := c.Precompile(t.Context(), writeHeld(t, c.Home, heldCase{})); err != nil {
		t.Fatal(err)
	}
	held := lookup(t, c, repo)
	if held.InputsDigest == local.InputsDigest {
		t.Fatalf("the held bundle is not an input of the cache key: %+v", held)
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
	c.LockOptions = fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}}
	r, err := c.Lookup(t.Context(), repo)
	if err != nil || !r.Hit || r.InputsDigest != held.InputsDigest {
		t.Fatalf("warm hit on the held stage while the cache lock was held: %+v, %v", r, err)
	}
	if d, rule := evaluate(t, r.Policy); d != policy.DecisionBlocked || rule != "org/no-fetch" {
		t.Fatalf("warm hit served %s by %s, want the held stage's blocked by org/no-fetch", d, rule)
	}
	path := filepath.Join(c.Home, "state", "compiled", "index.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var idx map[string]json.RawMessage
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatal(err)
	}
	delete(idx, "contexts") // an index written before roots were recorded
	if data, err = json.Marshal(idx); err != nil {
		t.Fatal(err)
	}
	writePolicy(t, path, string(data))
	if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrCache) || r.Policy != nil {
		t.Fatalf("a hit that records the context root ran without the lock: %+v, %v", r, err)
	}
}

func TestLastGoodRequiresCurrentHeldStage(t *testing.T) {
	for _, change := range []string{"first bundle", "replacement bundle", "membership", "same stage"} {
		t.Run(change, func(t *testing.T) {
			c, repo, _ := fixture(t)
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
			lookup(t, c, repo)
			held := writeHeld(t, c.Home, heldCase{})
			if change != "first bundle" {
				if err := c.Precompile(t.Context(), held); err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "replacement bundle":
				held.Bundle = policy.Digest([]byte("replacement"))
			case "membership":
				held.Membership = policy.Digest([]byte("new membership"))
			}
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), "version: [invalid]\n")
			if err := c.Precompile(t.Context(), held); err != nil {
				t.Fatal(err)
			}
			got, err := c.Lookup(t.Context(), repo)
			last, lastErr := c.LastGood(t.Context(), repo)
			if change == "same stage" {
				if err != nil || !got.LastGood || lastErr != nil || last == nil {
					t.Fatalf("same-stage fallback lost: %v, %v", err, lastErr)
				}
				if d, rule := evaluate(t, got.Policy); d != policy.DecisionBlocked || rule != "org/no-fetch" {
					t.Fatalf("fallback lost org denial: %s by %s", d, rule)
				}
			} else if !errors.Is(err, ErrPolicyInvalid) || got.Policy != nil || lastErr == nil || last != nil {
				t.Fatalf("stale stage reused: Lookup error %v, LastGood error %v", err, lastErr)
			}
		})
	}
}

// TestHeldBundleUnstagedFailsClosed: envelope files without a recorded stage yield no policy,
// including a valid signed bundle. Signature and identity verification belong to the sync caller;
// TestSyncRuntimeHeldVerification in internal/cli exercises that boundary.
func TestHeldBundleUnstagedFailsClosed(t *testing.T) {
	for name, tc := range map[string]heldCase{
		"valid signed bundle":           {},
		"payload changed after signing": {tamper: true},
		"signed by an unpinned key":     {seed: 2},
		"another organisation":          {org: "org_00000000000000000000000002"},
		"no device record":              {noDevice: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, repo, _ := fixture(t)
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("auto"))
			// Write the envelopes but deliberately do not hand a verified stage to the cache.
			writeHeld(t, c.Home, tc)
			if r, err := c.Lookup(t.Context(), repo); !errors.Is(err, ErrPolicyInvalid) || r.Policy != nil {
				t.Fatalf("Lookup = %+v, %v; want no policy and ErrPolicyInvalid", r, err)
			}
			if err := c.Precompile(t.Context(), nil); !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("Precompile = %v, want ErrPolicyInvalid", err)
			}
		})
	}
}

// TestPrecompile: after a sync wrote a new bundle, Precompile compiles the effective policy of every repository
// context of last_good, so the next hook call is a cache hit that already carries the organisation layer.
// Negative controls: unstaged documents yield no policy (TestHeldBundleUnstagedFailsClosed).
func TestPrecompile(t *testing.T) {
	c, repo, _ := fixture(t)
	local := Repository{Root: t.TempDir()}
	writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
	lookup(t, c, repo)
	lookup(t, c, local)
	verified := writeHeld(t, c.Home, heldCase{})
	if err := c.Precompile(t.Context(), verified); err != nil {
		t.Fatal(err)
	}
	for _, r := range []Repository{repo, local} {
		got := lookup(t, c, r)
		if d, rule := evaluate(t, got.Policy); !got.Hit || d != policy.DecisionBlocked || rule != "org/no-fetch" {
			t.Fatalf("after Precompile: hit %t, %s by %s; want a hit blocked by org/no-fetch", got.Hit, d, rule)
		}
	}
	// A home that never ran the hook has no context: nothing to compile, no error, no index written.
	empty, _, _ := fixture(t)
	if err := empty.Precompile(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(empty.Home, "state", "compiled", "index.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Precompile of an empty home wrote an index: %v", err)
	}
}

// stagedFile is the only staged file of c; a second one would be a stage that nothing removes.
func stagedFile(t *testing.T, c *Cache) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(c.Home, "state", "compiled", "held*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("staged files %v, %v; want one", files, err)
	}
	return files[0]
}

// TestStagedFileOfEarlierVersion: a stage recorded under the fixed name held.json still decides after an update of
// the binary, and the next sync replaces it.
func TestStagedFileOfEarlierVersion(t *testing.T) {
	c, repo, _ := fixture(t)
	h := writeHeld(t, c.Home, heldCase{})
	if err := c.Precompile(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(c.Home, "state", "compiled", "held.json")
	if err := os.Rename(stagedFile(t, c), legacy); err != nil {
		t.Fatal(err)
	}
	if d, rule := evaluate(t, lookup(t, c, repo).Policy); d != policy.DecisionBlocked || rule != "org/no-fetch" {
		t.Fatalf("stage of an earlier version: %s by %s", d, rule)
	}
	if err := c.Precompile(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	if got := stagedFile(t, c); got == legacy {
		t.Fatal("the next sync kept the fixed name")
	}
}

// TestStaged: the stage the hook decides by is reported as sync recorded it; without a bundle there is none, and a
// bundle that no sync recorded is an error, not an absent one.
func TestStaged(t *testing.T) {
	c, _, _ := fixture(t)
	reader := &Cache{Home: c.Home}
	if h, err := reader.Staged(t.Context()); h != nil || err != nil {
		t.Fatalf("without a bundle: %v, %v", h, err)
	}
	want := writeHeld(t, c.Home, heldCase{})
	if h, err := reader.Staged(t.Context()); h != nil || !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("unstaged bundle: %v, %v", h, err)
	}
	if err := c.Precompile(t.Context(), want); err != nil {
		t.Fatal(err)
	}
	got, err := reader.Staged(t.Context())
	if diff := cmp.Diff(want, got); err != nil || diff != "" {
		t.Fatalf("staged (-want +got), %v:\n%s", err, diff)
	}
	if h, err := (&Cache{Home: "relative"}).Staged(t.Context()); h != nil || !errors.Is(err, ErrInput) {
		t.Fatalf("relative home: %v, %v", h, err)
	}
}

// Corrupt staging must never be treated as an absent organisation policy.
func TestHeldStageCorruption(t *testing.T) {
	for _, damage := range []string{"missing", "changed", "oversized", "index"} {
		t.Run(damage, func(t *testing.T) {
			c, repo, _ := fixture(t)
			h := writeHeld(t, c.Home, heldCase{})
			if err := c.Precompile(t.Context(), h); err != nil {
				t.Fatal(err)
			}
			// Change local input to force a miss and a read of the staged documents.
			writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("auto"))
			path := stagedFile(t, c)
			switch damage {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "changed":
				writePolicy(t, path, "{}")
			case "oversized":
				writePolicy(t, path, string(bytes.Repeat([]byte("x"), maxHeld+1)))
			case "index":
				writePolicy(t, filepath.Join(c.Home, "state", "compiled", "index.json"), "{}")
			}
			if r, err := c.Lookup(t.Context(), repo); err == nil || r.Policy != nil {
				t.Fatalf("corrupt held stage yielded a policy: %v", err)
			}
			if h, err := c.Staged(t.Context()); err == nil || h != nil {
				t.Fatalf("corrupt held stage reported as staged: %v", err)
			}
		})
	}
}

// interruptedContext reports cancellation from its nth check on. Every file operation of the cache checks the
// context first, so the values of n are the points at which a sync can be interrupted.
type interruptedContext struct {
	context.Context

	left int
}

func (c *interruptedContext) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// TestInterruptedStagingKeepsAStage interrupts the replacement of a held stage at each of its steps: a later
// cache miss still finds a complete stage, the previous or the new one, and decides with its org rule.
func TestInterruptedStagingKeepsAStage(t *testing.T) {
	for n, finished := 0, false; !finished; n++ {
		c, repo, _ := fixture(t)
		writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("ask"))
		lookup(t, c, repo)
		held := writeHeld(t, c.Home, heldCase{})
		if err := c.Precompile(t.Context(), held); err != nil {
			t.Fatal(err)
		}
		held.Bundle, held.Version = policy.Digest([]byte("replacement")), 8
		finished = c.Precompile(&interruptedContext{Context: t.Context(), left: n}, held) == nil

		writePolicy(t, filepath.Join(c.Home, "policy.yaml"), document("auto")) // a miss reads the staged documents
		r, err := c.Lookup(t.Context(), repo)
		if err != nil {
			t.Fatalf("interrupted at check %d: no policy: %v", n, err)
		}
		if d, rule := evaluate(t, r.Policy); r.Hit || d != policy.DecisionBlocked || rule != "org/no-fetch" {
			t.Fatalf("interrupted at check %d: hit %t, %s by %s; want a miss blocked by org/no-fetch", n, r.Hit, d, rule)
		}
		if finished {
			stagedFile(t, c) // the finished run removed the previous stage
		}
		if n > 100 {
			t.Fatal("the staging never finished")
		}
	}
}

func TestPrecompileTrustedRepository(t *testing.T) {
	c, repo, _ := fixture(t)
	writePolicy(t, filepath.Join(repo.Root, ".secruna", "policy.yaml"), document("ask"))
	c.Trusted = func(context.Context, Repository, string) (bool, error) { return true, nil }
	c.TrustedRoots = func(context.Context) []string { return []string{repo.Root} }
	lookup(t, c, repo)
	h := writeHeld(t, c.Home, heldCase{})
	if err := c.Precompile(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	if r := lookup(t, c, repo); !r.Hit {
		t.Fatal("sync omitted the trusted repository input of a recorded remote context")
	}
}
