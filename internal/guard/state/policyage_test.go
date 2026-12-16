// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

func TestPolicyAgeProducerCompatibility(t *testing.T) {
	if membershipPayloadType != bundle.MembershipPayloadType {
		t.Fatal("membership payload type differs from the producer")
	}
	// The verifier accepts a 1 MiB payload plus base64 expansion and signature room.
	if want := base64.StdEncoding.EncodedLen(bundle.MaxPayloadBytes) + 64<<10; maxMembershipBytes < want {
		t.Errorf("envelope capacity = %d, want at least %d", maxMembershipBytes, want)
	}
	signer, err := sign.NewEd25519Signer("acme", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	for _, hours := range []int{0, 23, 24, 8760} {
		t.Run(fmt.Sprint(hours), func(t *testing.T) {
			m := &bundle.Membership{
				Schema: bundle.MembershipSchema, OrgID: "org_01000000000000000000000001",
				DeviceID: "dev_01000000000000000000000001", UserID: "usr_01000000000000000000000001",
				Teams: []bundle.Team{}, IssuedAt: "2026-11-20T09:00:00.000Z", ValidUntil: "2026-11-21T09:00:00.000Z",
				Settings: bundle.Settings{PolicyFetchIntervalS: 300, MaxUploadDetail: "minimal", MinGuardVersion: "0.0.0"},
			}
			if hours != 0 {
				m.Policy = &bundle.PolicySettings{MaxAgeHours: &hours}
			}
			payload, err := bundle.BuildMembership(m)
			if hours > 0 && hours < MinPolicyMaxAgeHours {
				if err == nil {
					t.Fatal("producer accepted a limit below the reader's minimum")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			envelope, err := sign.Seal(t.Context(), signer, bundle.MembershipPayloadType, payload)
			if err != nil {
				t.Fatal(err)
			}
			index, err := json.Marshal(map[string]any{"held": map[string]string{
				"membership": fmt.Sprintf("sha256:%x", sha256.Sum256(payload)),
			}})
			if err != nil {
				t.Fatal(err)
			}
			home := t.TempDir()
			for name, data := range map[string][]byte{
				"control/membership.dsse.json": envelope, "state/compiled/index.json": index,
				"state/sync.json": []byte(`{"last_membership_success_at":"2026-11-20T09:00:00Z"}`),
			} {
				path := filepath.Join(home, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// Expiry does not discard the held limit; sync keeps the expired membership offline.
			now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
			want := PolicyAge{}
			if hours != 0 {
				want = PolicyAge{LimitHours: hours, Age: 25 * time.Hour, Known: true}
			}
			if got := ReadPolicyAge(t.Context(), home, now); got != want {
				t.Fatalf("produced membership: got %+v, want %+v", got, want)
			}
		})
	}
}

func TestPolicyAgeVerifiedMembership(t *testing.T) {
	const limited = `{"policy":{"max_age_hours":24}}`
	const unlimited = `{}`
	digest := func(payload string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(payload))) }
	index := func(payload string) string { return `{"held":{"membership":"` + digest(payload) + `"}}` }
	cases := []struct {
		name, payload, index string
		want                 PolicyAge
	}{
		{"verified limit", limited, index(limited), PolicyAge{LimitHours: 24, Age: 25 * time.Hour, Known: true}},
		{"verified unset", unlimited, index(unlimited), PolicyAge{}},
		{"unverified unset", unlimited, "", PolicyAge{LimitHours: 24}},
		{"replaced unset", unlimited, index(limited), PolicyAge{LimitHours: 24}},
		{"replaced higher limit", `{"policy":{"max_age_hours":48}}`, index(limited), PolicyAge{LimitHours: 24}},
		{"deleted envelope", "", index(limited), PolicyAge{LimitHours: 24}},
		{"corrupt index", unlimited, "{", PolicyAge{LimitHours: 24}},
		{"missing digest", unlimited, `{"held":{}}`, PolicyAge{LimitHours: 24}},
		{"local only", "", "", PolicyAge{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				path := filepath.Join(home, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.payload != "" {
				write("control/membership.dsse.json", `{"payloadType":"application/vnd.secruna.membership.v1+json","payload":"`+base64.StdEncoding.EncodeToString([]byte(c.payload))+`"}`)
			}
			if c.index != "" {
				write("state/compiled/index.json", c.index)
			}
			write("state/sync.json", `{"last_membership_success_at":"2026-11-20T09:00:00Z"}`)
			now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
			if got := ReadPolicyAge(t.Context(), home, now); got != c.want {
				t.Fatalf("ReadPolicyAge = %+v, want %+v", got, c.want)
			}
		})
	}
}
