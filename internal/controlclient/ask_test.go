// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"testing/synctest"
	"time"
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

	home := enrolledHome(t)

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

// TestOpenApprovalsConnectTimeout: a connection to Control that is never established is given up
// after 3 s (guard-runtime §4.4 step 3.3), before the 5 s limit of the whole call. The dial is a
// stub that blocks, and the clock is the synthetic one of synctest.
func TestOpenApprovalsConnectTimeout(t *testing.T) {
	t.Parallel()

	home := enrolledHome(t)

	synctest.Test(t, func(t *testing.T) {
		var address string

		a, err := openApprovals(t.Context(), home, "v0.1.0", func(ctx context.Context, _, addr string) (net.Conn, error) {
			address = addr
			<-ctx.Done()

			return nil, ctx.Err()
		})
		if err != nil {
			t.Fatalf("openApprovals: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://control.example.com/v1/device/approvals/x/wait", nil)
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()

		resp, err := a.Client.http.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("a connection that is never established gave a response")
		}

		if got := time.Since(start); got != 3*time.Second {
			t.Errorf("connection given up after %v, want 3s", got)
		}

		if address != "control.example.com:443" {
			t.Errorf("dialled %q, want the enrolled origin", address)
		}
	})
}

// enrolledHome is the home of a device enrolled with control.example.com.
func enrolledHome(t *testing.T) string {
	t.Helper()

	home := filepath.Join(t.TempDir(), ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)

	if err := SaveDevice(t.Context(), home, Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: syncVectors(t)["BV-01"].KeySet, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	return home
}
