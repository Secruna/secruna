// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// forgedVersion is the highest version a canonical document carries: no genuine bundle exceeds it.
const forgedVersion = 1<<53 - 1

// revokedKeySet lists kidNext and kidPinned, the latter revoked from its first day as after a compromise.
func revokedKeySet(t *testing.T) []byte {
	t.Helper()
	var ks bundle.KeySet
	if err := json.Unmarshal(keySetOf(t, kidPinned, kidNext), &ks); err != nil {
		t.Fatal(err)
	}
	ks.Keys[0].RevokedAt = ks.Keys[0].NotBefore
	raw, err := canon.Marshal(ks)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// bundleSignedBy is the bundle of BV-01 with another version and key.
func bundleSignedBy(t *testing.T, vs map[string]syncVector, kid string, version int64) []byte {
	t.Helper()
	b := payloadOf[bundle.Bundle](t, vs["BV-01"].Envelope)
	b.BundleVersion = version
	return sealWith(t, kid, bundle.BundlePayloadType, b)
}

// TestSyncDropsFloorOfRevokedKey holds a bundle with a version that no genuine bundle reaches, signed by a key that is
// revoked now: its version refuses nothing, and the bundle does not become the fallback of the one that replaces it.
func TestSyncDropsFloorOfRevokedKey(t *testing.T) {
	vs := syncVectors(t)
	now := at(t, vs["BV-01"].Now)
	forged := bundleSignedBy(t, vs, kidPinned, forgedVersion)
	genuine := bundleSignedBy(t, vs, kidNext, 12)
	m := payloadOf[bundle.Membership](t, vs["BV-04"].Envelope)
	membership := sealWith(t, kidNext, bundle.MembershipPayloadType, m)
	m.KeySet = sealWith(t, kidPinned, sign.KeySetPayloadType, revokedKeySet(t))
	rotation := sealWith(t, kidPinned, bundle.MembershipPayloadType, m)

	for _, tc := range []struct {
		name                     string
		pinned, held, membership []byte
	}{
		{"revoked by the membership of the same run", vs["BV-01"].KeySet, vs["BV-04"].Envelope, rotation},
		{"revoked before the run", revokedKeySet(t), membership, membership},
		{"revoked before the run, membership not in force either", revokedKeySet(t), vs["BV-04"].Envelope, membership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, tc.pinned, tc.held, forged, `{"bundle_etag":"\"forged\"","last_bundle_check_at":"2026-11-22T14:59:00.000Z"}`)
			if err := h.sync("timer", now, serveBoth(ok200(tc.membership), ok200(genuine))); err != nil {
				t.Fatalf("Sync = %v, events %+v", err, h.logs)
			}
			if !bytes.Equal(h.file(bundleFile), genuine) {
				t.Fatal("the genuine bundle did not replace the one of the revoked key")
			}
			if h.file(previousBundleFile) != nil {
				t.Fatal("the bundle of the revoked key was kept as the previous bundle")
			}
			for _, r := range h.fake.seen() {
				if strings.Contains(r, "forged") {
					t.Fatalf("the request names the bundle of the revoked key: %s", r)
				}
			}
			// The genuine version is the floor from here on.
			h.logs = nil
			if err := h.sync("manual", now.Add(time.Minute), serveBoth(notModified(), ok200(bundleSignedBy(t, vs, kidNext, 11)))); !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync of a lower version = %v, want ErrRejected", err)
			}
			if len(h.logs) != 1 || h.logs[0].Rejection != string(bundle.Rollback) {
				t.Fatalf("events = %+v", h.logs)
			}
		})
	}
}

// TestSyncDropsRuntimeRejectionOfRevokedKey reverted a forged bundle at runtime: its version is recorded as rejected
// and must not refuse the genuine bundles either once the key is revoked. While the key is good it does.
func TestSyncDropsRuntimeRejectionOfRevokedKey(t *testing.T) {
	vs := syncVectors(t)
	now := at(t, vs["BV-01"].Now)
	membership := sealWith(t, kidNext, bundle.MembershipPayloadType, payloadOf[bundle.Membership](t, vs["BV-04"].Envelope))
	genuine := bundleSignedBy(t, vs, kidNext, 12)
	for _, tc := range []struct {
		name   string
		pinned []byte
		taken  bool
	}{
		{"revoked", revokedKeySet(t), true},
		// The refusal of a version that failed here at runtime is no failure of the run: the device state reports it.
		{"good", keySetOf(t, kidPinned, kidNext), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, tc.pinned, membership, heldBundle(t, vs), "")
			failures := fmt.Sprintf(`{"policy_hash":"","count":0,"rejected_bundle_version":%d}`, int64(forgedVersion))
			if err := os.WriteFile(filepath.Join(h.home, runtimeFailuresFile), []byte(failures), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.sync("timer", now, serveBoth(ok200(membership), ok200(genuine))); err != nil {
				t.Fatalf("Sync = %v", err)
			}
			if got := bytes.Equal(h.file(bundleFile), genuine); got != tc.taken {
				t.Fatalf("genuine bundle taken = %v", got)
			}
		})
	}
}

// TestSyncKeepsFloorWithoutRevocation holds the same bundle under keys that are not known to be revoked: only a
// revocation says that the version cannot be trusted, so the floor stays (SEC-43).
func TestSyncKeepsFloorWithoutRevocation(t *testing.T) {
	vs := syncVectors(t)
	now := at(t, vs["BV-01"].Now)
	membership := sealWith(t, kidNext, bundle.MembershipPayloadType, payloadOf[bundle.Membership](t, vs["BV-04"].Envelope))
	for _, tc := range []struct {
		name         string
		pinned, held []byte
	}{
		{"key in force", keySetOf(t, kidPinned, kidNext), bundleSignedBy(t, vs, kidPinned, forgedVersion)},
		{"key not listed", keySetOf(t, kidNext), bundleSignedBy(t, vs, kidPinned, forgedVersion)},
		{"another key revoked", revokedKeySet(t), bundleSignedBy(t, vs, kidStranger, forgedVersion)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, tc.pinned, membership, tc.held, "")
			if err := h.sync("timer", now, serveBoth(ok200(membership), ok200(bundleSignedBy(t, vs, kidNext, 12)))); !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync = %v, want ErrRejected", err)
			}
			if !bytes.Equal(h.file(bundleFile), tc.held) || len(h.logs) != 1 || h.logs[0].Rejection != string(bundle.Rollback) {
				t.Fatalf("held bundle replaced or not a rollback; events = %+v", h.logs)
			}
		})
	}
}
