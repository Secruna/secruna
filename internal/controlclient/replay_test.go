// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/event"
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
