// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
)

// checkOutcome requires a rejection to be one of the eleven values with an empty result, and an accepted document
// to be the only one set and its Build function to reproduce the accepted payload byte for byte: the Go types lose
// no member. The rollback check re-encodes the held bundle, so a bundle that the types cannot reproduce would
// later be refused as a rollback of itself.
func checkOutcome(t *testing.T, name string, res Result, rej Rejection) {
	t.Helper()
	if rej != "" {
		known := []Rejection{
			SchemaInvalid, TooLarge, UnknownKey, SignatureInvalid, OrgMismatch, DeviceMismatch,
			MembershipExpired, Rollback, HashMismatch, UnsupportedVersion, PolicyInvalid,
		}
		if !slices.Contains(known, rej) || !reflect.DeepEqual(Result{}, res) {
			t.Errorf("%s: rejection %q with result %+v, want a known value and no result", name, rej, res)
		}
		return
	}
	switch {
	case res.Bundle != nil && res.Stage != nil && res.Membership == nil:
		if rebuilt, err := BuildBundle(res.Bundle); err != nil || !bytes.Equal(rebuilt, res.Payload) {
			t.Errorf("%s: the accepted payload is not rebuilt from its bundle (%v)", name, err)
		}
	case res.Membership != nil && res.Bundle == nil && res.Stage == nil:
		if rebuilt, err := BuildMembership(res.Membership); err != nil || !bytes.Equal(rebuilt, res.Payload) {
			t.Errorf("%s: the accepted payload is not rebuilt from its membership (%v)", name, err)
		}
	default:
		t.Errorf("%s: accepted without exactly one document: %+v", name, res)
	}
}

// mutate calls visit once for every change of one member or element below v: replaced by a value of another type
// or range, removed, or an unknown member added. v is restored afterwards. The order is fixed.
func mutate(v any, path string, visit func(change string)) {
	replacements := []any{nil, "", "x", json.Number("0"), json.Number("1e30"), []any{}}
	switch n := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(n)) {
			old := n[k]
			for _, r := range replacements {
				n[k] = r
				visit(path + "/" + k + " replaced")
			}
			delete(n, k)
			visit(path + "/" + k + " removed")
			n[k] = old
			mutate(old, path+"/"+k, visit)
		}
		n["unexpected"] = true
		visit(path + " with an unknown member")
		delete(n, "unexpected")
	case []any:
		for i, old := range n {
			for _, r := range replacements {
				n[i] = r
				visit(path + "/[] replaced")
			}
			n[i] = old
			mutate(old, path+"/[]", visit)
		}
	}
}

// TestVerifyMutatedPayloads (SEC-9, SEC-42): every single-member change of a bundle and of a membership
// carrying a key set, validly signed, is refused with a known value and no result, or accepted as a document that
// its Build function reproduces. Verify does not panic on any of them.
func TestVerifyMutatedPayloads(t *testing.T) {
	t.Parallel()
	signer, err := sign.NewEd25519Signer(kidPinned, confKey(kidPinned))
	if err != nil {
		t.Fatal(err)
	}
	carrying := exampleMembership(t)
	carrying.KeySet = seal(t, kidPinned, sign.KeySetPayloadType, keySetDoc(t, kidPinned, kidNext))
	// The example bundle reduced to the two documents of its first stage, with every optional member present.
	small := exampleBundle(t)
	small.RollbackOf = ptr(int64(11))
	first := small.Rollout[0]
	small.Documents = slices.DeleteFunc(small.Documents, func(d Document) bool {
		return d.ID != first.OrgPolicy && d.ID != first.Overlays[paymentsTeam]
	})
	small.Rollout[1].OrgPolicy, small.Rollout[1].Overlays = first.OrgPolicy, map[string]string{}
	pinned, dev, now := pinnedKeySet(t), paymentsDevice(), mustTime(t, vectorNow)
	for _, tc := range []struct {
		name, payloadType string
		payload           []byte
	}{
		{"bundle", BundlePayloadType, mustCanon(t, small)},
		{"membership with a key set", MembershipPayloadType, mustCanon(t, carrying)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := generic(t, tc.payload)
			accepted, rejected := 0, 0
			mutate(doc, "", func(change string) {
				payload, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				env, err := sign.Seal(context.Background(), signer, tc.payloadType, payload)
				if err != nil {
					return // not signable, so no envelope reaches a device
				}
				res, rej := Verify(env, tc.payloadType, pinned, nil, dev, now)
				checkOutcome(t, change, res, rej)
				if rej == "" {
					accepted++
				} else {
					rejected++
				}
			})
			if accepted == 0 || rejected == 0 {
				t.Errorf("%d changes accepted and %d rejected, want some of each", accepted, rejected)
			}
		})
	}
}

// TestVerifyMutatedEnvelopes (SEC-42): an envelope text with changed, removed or inserted bytes is refused with a
// known value and no result, or still carries the signed payload unchanged. The seed is fixed.
func TestVerifyMutatedEnvelopes(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(5, 42)) //nolint:gosec // G404: deterministic test generator, not a secret
	pinned, dev, now := pinnedKeySet(t), paymentsDevice(), mustTime(t, vectorNow)
	for _, tc := range []struct {
		payloadType string
		payload     []byte
	}{
		{BundlePayloadType, mustCanon(t, exampleBundle(t))},
		{MembershipPayloadType, mustCanon(t, exampleMembership(t))},
	} {
		env := seal(t, kidPinned, tc.payloadType, tc.payload)
		for range 1000 {
			changed := slices.Clone(env)
			at := rng.IntN(len(changed))
			switch rng.IntN(4) {
			case 0:
				changed[at] ^= 1 << rng.IntN(8)
			case 1:
				changed = changed[:at]
			case 2:
				changed = slices.Delete(changed, at, min(at+1+rng.IntN(8), len(changed)))
			case 3:
				changed = slices.Insert(changed, at, `{}[]":, \0`[rng.IntN(10)])
			}
			res, rej := Verify(changed, tc.payloadType, pinned, nil, dev, now)
			checkOutcome(t, tc.payloadType, res, rej)
			if rej == "" && !bytes.Equal(res.Payload, tc.payload) {
				t.Errorf("%s: a changed envelope was accepted with another payload", tc.payloadType)
			}
		}
	}
}

// TestMembershipValidityInterval (policy-language C.3): valid_until is after issued_at. A membership whose
// interval is empty or reversed is refused by Verify, also while valid_until is still ahead of the device's clock,
// and by BuildMembership.
func TestMembershipValidityInterval(t *testing.T) {
	t.Parallel()
	pinned, dev, now := pinnedKeySet(t), paymentsDevice(), mustTime(t, vectorNow)
	for _, tc := range []struct {
		name, issued, until string
		want                Rejection
		wantErr             error
	}{
		{"valid_until before issued_at", "2026-11-22T16:00:00.000Z", "2026-11-22T15:59:59.999Z", SchemaInvalid, ErrInvalid},
		{"valid_until equal to issued_at", "2026-11-22T16:00:00.000Z", "2026-11-22T16:00:00.000Z", SchemaInvalid, ErrInvalid},
		{"valid_until is not a date", "2026-11-22T14:00:00.000Z", "2026-13-22T16:00:00.000Z", SchemaInvalid, ErrInvalid},
		{"valid_until one millisecond after issued_at", "2026-11-22T16:00:00.000Z", "2026-11-22T16:00:00.001Z", "", nil},
	} {
		m := exampleMembership(t)
		m.IssuedAt, m.ValidUntil = tc.issued, tc.until
		res, rej := Verify(seal(t, kidPinned, MembershipPayloadType, mustCanon(t, m)), MembershipPayloadType, pinned, nil, dev, now)
		if rej != tc.want || (res.Membership != nil) != (tc.want == "") {
			t.Errorf("Verify, %s: rejection %q (membership %v), want %q", tc.name, rej, res.Membership != nil, tc.want)
		}
		if out, err := BuildMembership(m); !errors.Is(err, tc.wantErr) || (out != nil) != (tc.wantErr == nil) {
			t.Errorf("BuildMembership, %s: %v, want %v", tc.name, err, tc.wantErr)
		}
	}
	bad := exampleMembership(t)
	bad.IssuedAt = "2026-11-31T00:00:00.000Z"
	if out, err := BuildMembership(bad); !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("BuildMembership, issued_at is not a date: %v, want %v", err, ErrInvalid)
	}
}
