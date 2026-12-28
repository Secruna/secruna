// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

// TestSyncRefusesReplayedMembership: a membership that was issued before the held one is refused although its
// signature and its period are valid, so that an earlier document cannot restore an earlier team, setting or key set.
// The same document again, a later one, and any valid one after the held one has expired are accepted. A held one whose
// issue time lies in the future refuses nothing, so that it cannot keep out the document with the next key set.
func TestSyncRefusesReplayedMembership(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	issued := func(from, until time.Time) []byte {
		m := payloadOf[bundle.Membership](t, vs["BV-04"].Envelope)
		m.IssuedAt, m.ValidUntil = from.UTC().Format(stampLayout), until.UTC().Format(stampLayout)
		return sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
	}
	day := 24 * time.Hour
	held := issued(now.Add(-time.Hour), now.Add(day))
	future := issued(now.Add(30*day), now.Add(60*day))
	for _, tc := range []struct {
		name         string
		held, served []byte
		state        string // sync.json: the server time minus the device time
		refused      bool
		newKeys      bool
	}{
		{name: "earlier", held: held, served: issued(now.Add(-2*time.Hour), now.Add(2*day)), refused: true},
		{name: "earlier by a millisecond", held: held, served: issued(now.Add(-time.Hour-time.Millisecond), now.Add(day)), refused: true},
		{name: "the same", held: held, served: held},
		{name: "later", held: held, served: issued(now, now.Add(day))},
		{name: "earlier than an expired one", held: issued(now.Add(-time.Hour), now.Add(-time.Minute)), served: issued(now.Add(-2*time.Hour), now.Add(day))},
		{name: "no held one", served: held},
		{name: "earlier than one from the future", held: future, served: held},
		{name: "a new key set after one from the future", held: future, served: []byte(vs["BV-05"].Envelope), newKeys: true},
		{name: "earlier than one within the clock tolerance", held: issued(now.Add(4*time.Minute), now.Add(day)), served: held, refused: true},
		{name: "earlier than one beyond the clock tolerance", held: issued(now.Add(6*time.Minute), now.Add(day)), served: held},
		{name: "earlier, on a device with a slow clock", state: `{"server_time_offset_ms":3600000}`, held: issued(now.Add(time.Hour), now.Add(day)), served: held, refused: true},
		{name: "earlier, with a server time in the past", state: `{"server_time_offset_ms":-7200000}`, held: held, served: issued(now.Add(-2*time.Hour), now.Add(day)), refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, v.KeySet, tc.held, v.Envelope, tc.state)
			err := h.sync("manual", now, serveBoth(ok200(tc.served), notModified()))
			if !tc.refused {
				if err != nil || !bytes.Equal(h.file("control/membership.dsse.json"), tc.served) {
					t.Fatalf("Sync = %v; the membership was not taken", err)
				}
				d, err := ReadDevice(t.Context(), h.home)
				if err != nil || bytes.Contains(d.Keyset, []byte(kidNext)) != tc.newKeys {
					t.Fatalf("new key set pinned: want %t (%v)", tc.newKeys, err)
				}
				return
			}
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync = %v, want ErrRejected", err)
			}
			if !bytes.Equal(h.file("control/membership.dsse.json"), tc.held) {
				t.Fatal("the earlier membership replaced the held one")
			}
			if diff := cmp.Diff([]logged{{Type: string(event.TypeBundleRejected), Rejection: string(bundle.Rollback)}}, h.logs); diff != "" {
				t.Fatalf("events (-want +got):\n%s", diff)
			}
		})
	}
}

// TestSyncRefusesReplayedMembershipUnverified: the held membership keeps refusing an earlier one while a held document
// does not verify, as after its key was revoked. A membership that verifies by itself stays in force, so the next
// bundle gets the stage of its teams. When it does not verify either, only its issue time counts, and no bundle is taken
// until a membership is accepted: without teams the bundle would select the stage of everyone else.
func TestSyncRefusesReplayedMembershipUnverified(t *testing.T) {
	vs := syncVectors(t)
	v := vs["BV-01"]
	now := at(t, v.Now)
	issued := func(kid string, from time.Time, change func(*bundle.Membership)) []byte {
		m := payloadOf[bundle.Membership](t, vs["BV-04"].Envelope)
		m.IssuedAt, m.ValidUntil = from.UTC().Format(stampLayout), now.Add(24*time.Hour).UTC().Format(stampLayout)
		if change != nil {
			change(m)
		}
		return sealWith(t, kid, bundle.MembershipPayloadType, m)
	}
	noTeams := func(m *bundle.Membership) { m.Teams = m.Teams[:0] }
	old := payloadOf[bundle.Bundle](t, v.Envelope)
	old.BundleVersion = heldBundleVersion
	revokedBundle := sealWith(t, kidNext, bundle.BundlePayloadType, old)
	held, revoked := issued(kidPinned, now.Add(-time.Hour), nil), issued(kidNext, now.Add(-time.Hour), nil)
	earlier, later := issued(kidPinned, now.Add(-2*time.Hour), noTeams), issued(kidPinned, now, nil)
	otherDevice := issued(kidPinned, now, func(m *bundle.Membership) { m.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9y" })
	otherOrg := issued(kidPinned, now, func(m *bundle.Membership) { m.OrgID = "org_01jcz8p4m2n6q8r0s2t4v6w8x1" })
	for _, tc := range []struct {
		name                 string
		held, bundle, served []byte
		refused, newBundle   bool
	}{
		{name: "earlier, the bundle does not verify", held: held, bundle: revokedBundle, served: earlier, refused: true, newBundle: true},
		{name: "earlier, the bundle is corrupted", held: held, bundle: []byte("{not a bundle"), served: earlier, refused: true, newBundle: true},
		{name: "later, the bundle does not verify", held: held, bundle: revokedBundle, served: later, newBundle: true},
		{name: "earlier, neither verifies", held: revoked, bundle: revokedBundle, served: earlier, refused: true},
		{name: "earlier, the membership does not verify", held: revoked, bundle: heldBundle(t, vs), served: earlier, refused: true},
		{name: "later, neither verifies", held: revoked, bundle: revokedBundle, served: later, newBundle: true},
		{name: "earlier than one of another device", held: otherDevice, bundle: revokedBundle, served: held, newBundle: true},
		{name: "earlier than one of another organisation", held: otherOrg, bundle: revokedBundle, served: held, newBundle: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, keySetOf(t, kidPinned), tc.held, tc.bundle, "")
			h.now, h.fake.serve = now, serveBoth(ok200(tc.served), ok200(v.Envelope))
			cfg := h.config("manual")
			var modes []string
			cfg.Compile = func(_ context.Context, held Held) (string, error) {
				modes = append(modes, held.Stage.Mode)
				return policy.Digest([]byte(held.Stage.Mode)), nil
			}
			if err := Sync(t.Context(), cfg); errors.Is(err, ErrRejected) != tc.refused || !tc.refused && err != nil {
				t.Fatalf("Sync = %v, refused: want %t", err, tc.refused)
			}
			wantMembership, wantBundle, wantModes := tc.served, tc.bundle, []string(nil)
			if tc.refused {
				wantMembership = tc.held
			}
			if tc.newBundle {
				wantBundle, wantModes = v.Envelope, []string{"enforce"}
			}
			if !bytes.Equal(h.file("control/membership.dsse.json"), wantMembership) {
				t.Error("the wrong membership is held after the sync")
			}
			if !bytes.Equal(h.file("control/bundle.dsse.json"), wantBundle) {
				t.Error("the wrong bundle is held after the sync")
			}
			if diff := cmp.Diff(wantModes, modes); diff != "" {
				t.Errorf("compiled stages (-want +got):\n%s", diff)
			}
			if got := len(h.logs) > 0 && h.logs[0].Rejection == string(bundle.Rollback); got != tc.refused {
				t.Errorf("rollback logged: want %t, events %+v", tc.refused, h.logs)
			}
		})
	}
}

// TestSaveDeviceAfterCrash: temporary files that earlier processes left behind do not stop a change of the device
// record, and a completed change leaves none.
func TestSaveDeviceAfterCrash(t *testing.T) {
	vs := syncVectors(t)
	h := newSyncHome(t, vs["BV-01"].KeySet, nil, nil, "")
	for _, name := range []string{"device.json.tmp", "device.json.0011223344556677.tmp"} {
		if err := os.WriteFile(filepath.Join(h.home, "control", name), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := ReadDevice(t.Context(), h.home)
	if err != nil {
		t.Fatal(err)
	}
	d.Label = "renamed"
	if err := SaveDevice(t.Context(), h.home, d); err != nil {
		t.Fatalf("SaveDevice = %v", err)
	}
	if d, err = ReadDevice(t.Context(), h.home); err != nil || d.Label != "renamed" {
		t.Fatalf("ReadDevice = %q, %v", d.Label, err)
	}
	entries, err := filepath.Glob(filepath.Join(h.home, "control", "device.json*"))
	if err != nil || len(entries) != 3 {
		t.Fatalf("files after the change: %v %v; want the record and the two that were there", entries, err)
	}
}
