// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// MinPolicyMaxAgeHours is the smallest policy.max_age_hours an organisation can set.
const MinPolicyMaxAgeHours = 24

const (
	membershipPayloadType = "application/vnd.secruna.membership.v1+json"
	maxMembershipBytes    = 1 << 20
	maxSyncBytes          = 8 << 20
	maxClockOffset        = 365 * 24 * time.Hour
)

// PolicyAge is the maximum policy age as the device holds it: the limit of the last verified membership and the
// time since the last successful membership fetch.
type PolicyAge struct {
	// LimitHours is policy.max_age_hours of the held membership; 0 is no limit.
	LimitHours int
	// Age is the corrected device clock minus last_membership_success_at; meaningful only when Known.
	Age time.Duration
	// Known is false when the fetch time is absent, unparsable or after the corrected clock (clock set back).
	Known bool
}

// Stale reports whether a set limit is exceeded. Under a limit, an unknown age is stale (fail closed).
func (p PolicyAge) Stale() bool {
	return p.LimitHours > 0 && (!p.Known || p.Age > time.Duration(p.LimitHours)*time.Hour)
}

// ReadPolicyAge reads policy.max_age_hours from the held membership envelope control/membership.dsse.json (sync
// writes it only after verifying it, so the hook does not verify it again) and, only when a limit is set,
// last_membership_success_at and server_time_offset_ms from state/sync.json. No held membership, or one
// without the member, is no limit. A membership that cannot be read, or a limit below the minimum, is the
// minimum limit with an unknown age, so it can only make the device stricter.
func ReadPolicyAge(ctx context.Context, home string, now time.Time) PolicyAge {
	raw, present, err := readLimited(ctx, filepath.Join(home, "control", "membership.dsse.json"), maxMembershipBytes)
	if !present && err == nil {
		return PolicyAge{}
	}
	closed := PolicyAge{LimitHours: MinPolicyMaxAgeHours}
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}
	if err != nil || json.Unmarshal(raw, &env) != nil || env.PayloadType != membershipPayloadType {
		return closed
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	var doc struct {
		Policy *struct {
			MaxAgeHours *int `json:"max_age_hours"`
		} `json:"policy"`
	}
	if err != nil || json.Unmarshal(payload, &doc) != nil {
		return closed
	}
	if doc.Policy == nil || doc.Policy.MaxAgeHours == nil {
		return PolicyAge{}
	}
	if *doc.Policy.MaxAgeHours < MinPolicyMaxAgeHours {
		return closed
	}
	age := PolicyAge{LimitHours: *doc.Policy.MaxAgeHours}
	raw, present, err = readLimited(ctx, filepath.Join(home, "state", "sync.json"), maxSyncBytes)
	var sync struct {
		LastMembershipSuccessAt string `json:"last_membership_success_at"`
		ServerTimeOffsetMS      int64  `json:"server_time_offset_ms"`
	}
	if !present || err != nil || json.Unmarshal(raw, &sync) != nil {
		return age
	}
	offset := time.Duration(sync.ServerTimeOffsetMS) * time.Millisecond
	fetched, err := time.Parse(time.RFC3339Nano, sync.LastMembershipSuccessAt)
	if err != nil || offset > maxClockOffset || offset < -maxClockOffset {
		return age
	}
	// last_membership_success_at is in server time (guard-runtime §14.5 point 5).
	corrected := now.Add(offset)
	if corrected.Before(fetched) {
		return age
	}
	age.Age, age.Known = corrected.Sub(fetched), true
	return age
}

// readLimited reads at most limit bytes of path; present is false when the file does not exist. A larger file is
// an error.
func readLimited(ctx context.Context, path string, limit int64) (data []byte, present bool, err error) {
	if err = ctx.Err(); err != nil {
		return nil, false, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: path is a fixed name under the Guard home.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("state: file exceeds its limit")
	}
	return data, true, err
}
