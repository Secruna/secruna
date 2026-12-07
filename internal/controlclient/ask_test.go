// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestOpenApprovalsFailsClosed: without a readable enrolment there is no approvals client; the
// hook then resolves the Ask through the rule's on_unreachable.
func TestOpenApprovalsFailsClosed(t *testing.T) {
	t.Parallel()

	for name, device := range map[string]string{
		"no enrolment":        "",
		"unparsable":          "{",
		"not a device record": `{"device_id":"dev_00000000000000000000000001"}`,
	} {
		home := t.TempDir()
		if device != "" {
			if err := os.MkdirAll(filepath.Join(home, "control"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "control", "device.json"), []byte(device), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		if a, err := OpenApprovals(t.Context(), home, "0.1.0"); err == nil || a.Client != nil {
			t.Errorf("%s: OpenApprovals = (client %v, %v), want no client and an error", name, a.Client != nil, err)
		}
	}
}

// TestOpenApprovalsBuildsFromTheEnrolment: an enrolled home gives a client for that device, with
// the clock and a random version-4 Idempotency-Key source; the key is not read until a request
// is signed.
func TestOpenApprovalsBuildsFromTheEnrolment(t *testing.T) {
	t.Parallel()

	home := filepath.Join(t.TempDir(), ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)

	if err := SaveDevice(t.Context(), home, Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: syncVectors(t)["BV-01"].KeySet, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	a, err := OpenApprovals(t.Context(), home, "v0.1.0")
	if err != nil {
		t.Fatalf("OpenApprovals: %v", err)
	}

	if a.Client == nil || a.Home != home || a.Now == nil || a.NewUUID == nil {
		t.Fatalf("OpenApprovals = %+v, want a client, the home, a clock and a key source", a)
	}

	first, second := a.NewUUID(), a.NewUUID()
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(first) || first == second {
		t.Fatalf("NewUUID = %q, %q; want two different version-4 UUIDs", first, second)
	}
}
