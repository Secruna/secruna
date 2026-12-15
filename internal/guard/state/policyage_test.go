// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
