// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

// settingsNow is the time of the shared membership vector.
const settingsNow = "2026-11-22T15:00:00.000Z"

// settingsDoc is a membership of the vector device with the two enforcement settings.
func settingsDoc(t *testing.T, vs map[string]syncVector, upload string, guard bool) *bundle.Membership {
	t.Helper()
	m := payloadOf[bundle.Membership](t, vs["BV-04"].Envelope)
	m.Settings.ScanUpload, m.Settings.GuardRequired = upload, &guard
	return m
}

// forgedMembership returns m as a document that must not be accepted: signed by a key outside the pinned set
// (stranger), carried under the signature of another payload (tampered), or validly signed but past valid_until
// (expired).
func forgedMembership(t *testing.T, vs map[string]syncVector, kind string, m *bundle.Membership) []byte {
	t.Helper()
	switch kind {
	case "stranger":
		return sealWith(t, kidStranger, bundle.MembershipPayloadType, m)
	case "expired":
		m.IssuedAt, m.ValidUntil = "2026-11-20T14:31:06.000Z", "2026-11-21T14:31:06.000Z"
		return sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
	case "unknown":
		m.Settings.ScanUpload = "always"
		return sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
	}
	payload, err := canon.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(vs["BV-04"].Envelope, &env); err != nil {
		t.Fatal(err)
	}
	env["payload"], _ = json.Marshal(base64.StdEncoding.EncodeToString(payload))
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func settingsOf(t *testing.T, home string) OrgSettings {
	t.Helper()
	s, err := ReadOrgSettings(t.Context(), home)
	if err != nil {
		t.Fatalf("ReadOrgSettings: %v", err)
	}
	return s
}

// TestSettingsFromVerifiedMembership: a device without a membership has unknown settings; a membership that
// verifies at sync carries settings.scan_upload and settings.guard_required to the device, and a later verified
// membership with user_choice lifts them again (FR-4.21).
func TestSettingsFromVerifiedMembership(t *testing.T) {
	vs := syncVectors(t)
	if got, err := ReadOrgSettings(t.Context(), newSyncHome(t, keySetOf(t, kidPinned), nil, nil, "").home); got != (OrgSettings{}) || !errors.Is(err, ErrSettingsUnverified) {
		t.Fatalf("no membership: %+v, %v; want unknown settings", got, err)
	}
	// The vector membership is an older document without the two settings: user_choice and not required.
	h := newSyncHome(t, keySetOf(t, kidPinned), vs["BV-04"].Envelope, heldBundle(t, vs), "")
	if got := settingsOf(t, h.home); got != (OrgSettings{}) {
		t.Fatalf("membership without the settings: %+v, want no enforcement", got)
	}
	now := at(t, settingsNow)
	enforced := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, "enforced", true))
	if err := h.sync("manual", now, serveBoth(ok200(enforced), notModified())); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got, want := settingsOf(t, h.home), (OrgSettings{ScanUploadEnforced: true, GuardRequired: true}); got != want {
		t.Fatalf("after a verified membership: %+v, want %+v", got, want)
	}
	// The held membership stays the source after it expired: the last verified settings apply while Control is away.
	if err := h.sync("manual", now.Add(48*time.Hour), func(string) reply { return reply{err: errors.New("dial tcp: connection refused")} }); err == nil {
		t.Fatal("Sync succeeded without Control")
	}
	if got, want := settingsOf(t, h.home), (OrgSettings{ScanUploadEnforced: true, GuardRequired: true}); got != want {
		t.Fatalf("after the held membership expired: %+v, want %+v", got, want)
	}
	h2 := newSyncHome(t, keySetOf(t, kidPinned), enforced, heldBundle(t, vs), "")
	choice := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, "user_choice", false))
	if err := h2.sync("manual", now, serveBoth(ok200(choice), notModified())); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := settingsOf(t, h2.home); got != (OrgSettings{}) {
		t.Fatalf("after user_choice: %+v, want no enforcement", got)
	}
}

// TestSettingsForgedMembership: a membership with a bad signature that carries enforced is rejected at sync and
// the device keeps its previous settings; a forged one that would lift enforcement is rejected as well.
func TestSettingsForgedMembership(t *testing.T) {
	vs := syncVectors(t)
	for _, tc := range []struct {
		name         string
		held, forged OrgSettings
	}{
		{"forged enforced", OrgSettings{}, OrgSettings{ScanUploadEnforced: true, GuardRequired: true}},
		{"forged user_choice", OrgSettings{ScanUploadEnforced: true, GuardRequired: true}, OrgSettings{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, uploadValue(tc.held), tc.held.GuardRequired))
			h := newSyncHome(t, keySetOf(t, kidPinned), held, heldBundle(t, vs), "")
			forged := forgedMembership(t, vs, "tampered", settingsDoc(t, vs, uploadValue(tc.forged), tc.forged.GuardRequired))
			if err := h.sync("manual", at(t, settingsNow), serveBoth(ok200(forged), notModified())); !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync = %v, want ErrRejected", err)
			}
			if got := settingsOf(t, h.home); got != tc.held {
				t.Fatalf("settings %+v, want the previous %+v", got, tc.held)
			}
		})
	}
}

func uploadValue(s OrgSettings) string {
	if s.ScanUploadEnforced {
		return "enforced"
	}
	return "user_choice"
}

func TestSettingsRetainedAfterHeldReplacement(t *testing.T) {
	vs := syncVectors(t)
	all := []OrgSettings{{}, {ScanUploadEnforced: true}, {GuardRequired: true}, {ScanUploadEnforced: true, GuardRequired: true}}
	for _, previous := range all {
		for _, kind := range []string{"stranger", "tampered", "expired", "unknown", "garbage", "missing"} {
			t.Run(uploadValue(previous)+"/"+kind, func(t *testing.T) {
				h := newSyncHome(t, keySetOf(t, kidPinned), nil, heldBundle(t, vs), "")
				good := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, uploadValue(previous), previous.GuardRequired))
				if err := h.sync("manual", at(t, settingsNow), serveBoth(ok200(good), notModified())); err != nil {
					t.Fatal(err)
				}
				// Damage the active copy before any command reads its settings.
				offered := settingsDoc(t, vs, uploadValue(OrgSettings{ScanUploadEnforced: !previous.ScanUploadEnforced}), !previous.GuardRequired)
				bad := forgedMembership(t, vs, kind, offered)
				switch kind {
				case "unknown":
					offered.Settings.ScanUpload = "always"
					bad = sealWith(t, kidPinned, bundle.MembershipPayloadType, offered)
				case "garbage":
					bad = []byte("{")
				}
				path := filepath.Join(h.home, membershipFile)
				if kind == "missing" {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, bad, 0o600); err != nil {
					t.Fatal(err)
				}
				if got := settingsOf(t, h.home); got != previous {
					t.Fatalf("settings after replacement = %+v, want previous %+v", got, previous)
				}
				// A later accepted document must replace the retained settings, too.
				choice := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, "user_choice", false))
				if err := h.sync("manual", at(t, settingsNow), serveBoth(ok200(choice), notModified())); err != nil {
					t.Fatal(err)
				}
				if got := settingsOf(t, h.home); got != (OrgSettings{}) {
					t.Fatalf("settings after accepted user_choice = %+v", got)
				}
			})
		}
	}
}

// TestSettingsPropertyForgedOrExpired: for every pair of held and offered settings and every kind of document
// that fails verification (unknown key, payload under another signature, expired), the effective settings after
// the sync are the held ones.
func TestSettingsPropertyForgedOrExpired(t *testing.T) {
	vs := syncVectors(t)
	all := []OrgSettings{{}, {ScanUploadEnforced: true}, {GuardRequired: true}, {ScanUploadEnforced: true, GuardRequired: true}}
	for _, held := range all {
		for _, offered := range all {
			for _, kind := range []string{"stranger", "tampered", "expired", "unknown"} {
				env := sealWith(t, kidPinned, bundle.MembershipPayloadType, settingsDoc(t, vs, uploadValue(held), held.GuardRequired))
				h := newSyncHome(t, keySetOf(t, kidPinned), env, heldBundle(t, vs), "")
				if err := h.sync("manual", at(t, settingsNow), serveBoth(ok200(env), notModified())); err != nil {
					t.Fatal(err)
				}
				bad := forgedMembership(t, vs, kind, settingsDoc(t, vs, uploadValue(offered), offered.GuardRequired))
				if err := h.sync("manual", at(t, settingsNow), serveBoth(ok200(bad), notModified())); !errors.Is(err, ErrRejected) {
					t.Fatalf("%s %+v over %+v: Sync = %v, want ErrRejected", kind, offered, held, err)
				}
				if got := settingsOf(t, h.home); got != held {
					t.Fatalf("%s %+v over %+v: settings became %+v", kind, offered, held, got)
				}
			}
		}
	}
}

func TestSettingsRetainedSourceMustVerify(t *testing.T) {
	vs := syncVectors(t)
	for _, kind := range []string{"stranger", "tampered", "unknown", "garbage", "another device", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			m := settingsDoc(t, vs, "enforced", true)
			h := newSyncHome(t, keySetOf(t, kidPinned), sealWith(t, kidPinned, bundle.MembershipPayloadType, m), nil, "")
			bad := forgedMembership(t, vs, kind, m)
			switch kind {
			case "unknown":
				m.Settings.ScanUpload = "always"
				bad = sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
			case "another device":
				m.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9y"
				bad = sealWith(t, kidPinned, bundle.MembershipPayloadType, m)
			case "garbage":
				bad = []byte("{")
			case "oversized":
				bad = make([]byte, maxEnvelope+1)
			}
			if err := os.WriteFile(filepath.Join(h.home, "control/settings.dsse.json"), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			// The held membership, verified by sync, still carries the last verified settings.
			want := OrgSettings{ScanUploadEnforced: true, GuardRequired: true}
			if got, err := ReadOrgSettings(t.Context(), h.home); got != want || err != nil {
				t.Fatalf("unverified snapshot over a verified held copy: %+v, %v; want %+v", got, err, want)
			}
			// Neither copy verifies: unknown settings, never permission to opt out.
			if err := os.WriteFile(filepath.Join(h.home, "control/membership.dsse.json"), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadOrgSettings(t.Context(), h.home); got != (OrgSettings{}) || !errors.Is(err, ErrSettingsUnverified) {
				t.Fatalf("no copy verifies: %+v, %v; want unknown settings", got, err)
			}
		})
	}
}

// TestSettingsHeldCopyNotVerified: a held file that does not verify (replaced on the device), an unreadable
// enrolment and a setting value this version does not know yield no settings and an error, never the settings of
// the unverified copy.
func TestSettingsHeldCopyNotVerified(t *testing.T) {
	vs := syncVectors(t)
	enforced := settingsDoc(t, vs, "enforced", true)
	unknown := settingsDoc(t, vs, "always", false)
	for _, tc := range []struct {
		name string
		held []byte
	}{
		{"unknown key", forgedMembership(t, vs, "stranger", enforced)},
		{"tampered payload", forgedMembership(t, vs, "tampered", enforced)},
		{"not an envelope", []byte("{")},
		{"unknown value", sealWith(t, kidPinned, bundle.MembershipPayloadType, unknown)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, keySetOf(t, kidPinned), tc.held, nil, "")
			got, err := ReadOrgSettings(t.Context(), h.home)
			if !errors.Is(err, ErrSettingsUnverified) || got != (OrgSettings{}) {
				t.Fatalf("ReadOrgSettings = %+v, %v; want no settings and ErrSettingsUnverified", got, err)
			}
		})
	}
	t.Run("another device", func(t *testing.T) {
		other := settingsDoc(t, vs, "enforced", true)
		other.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9y"
		h := newSyncHome(t, keySetOf(t, kidPinned), sealWith(t, kidPinned, bundle.MembershipPayloadType, other), nil, "")
		if got, err := ReadOrgSettings(t.Context(), h.home); !errors.Is(err, ErrSettingsUnverified) || got != (OrgSettings{}) {
			t.Fatalf("ReadOrgSettings = %+v, %v", got, err)
		}
	})
	t.Run("enrolment unreadable", func(t *testing.T) {
		h := newSyncHome(t, keySetOf(t, kidPinned), sealWith(t, kidPinned, bundle.MembershipPayloadType, enforced), nil, "")
		if err := os.WriteFile(filepath.Join(h.home, "control", "device.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadOrgSettings(t.Context(), h.home); !errors.Is(err, ErrSettingsUnverified) || got != (OrgSettings{}) {
			t.Fatalf("ReadOrgSettings = %+v, %v", got, err)
		}
	})
}
