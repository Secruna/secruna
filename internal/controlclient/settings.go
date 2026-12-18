// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// OrgSettings are the enforcement settings of the organisation an enrolled device belongs to.
type OrgSettings struct {
	// ScanUploadEnforced: settings.scan_upload is enforced.
	ScanUploadEnforced bool
	// GuardRequired: settings.guard_required is true.
	GuardRequired bool
}

// ErrSettingsUnverified means the organisation's settings cannot be read from a verified membership.
var ErrSettingsUnverified = errors.New("controlclient: the organisation's settings cannot be verified")

// settingsFile retains the last membership accepted by Sync separately from its active copy.
const settingsFile = "control/settings.dsse.json"

// ReadOrgSettings returns settings from the signed membership retained by Sync, checking its signature and
// device identity again. Only Sync replaces that snapshot, after full verification including expiry; damage or
// replacement of the active membership cannot change the settings. Retained settings survive valid_until.
// Older installations without a snapshot use the held membership. Missing or unverifiable settings return
// ErrSettingsUnverified, never permission to opt out. This read changes no files.
func ReadOrgSettings(ctx context.Context, home string) (OrgSettings, error) {
	device, err := ReadDevice(ctx, home)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	pinned, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	data, err := readFile(ctx, home, settingsFile)
	if errors.Is(err, os.ErrNotExist) {
		data, err = readFile(ctx, home, membershipFile)
	}
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	env, err := sign.ParseEnvelope(data)
	if err != nil || env.PayloadType() != bundle.MembershipPayloadType {
		return OrgSettings{}, ErrSettingsUnverified
	}
	payload, _, err := sign.Accept(env, pinned)
	var m bundle.Membership
	if err != nil || json.Unmarshal(payload, &m) != nil || m.OrgID != device.OrgID || m.DeviceID != device.DeviceID {
		return OrgSettings{}, ErrSettingsUnverified
	}
	return membershipSettings(&m)
}

func membershipSettings(m *bundle.Membership) (OrgSettings, error) {
	out := OrgSettings{GuardRequired: m.Settings.GuardRequired != nil && *m.Settings.GuardRequired}
	switch m.Settings.ScanUpload {
	case "", "user_choice":
	case "enforced":
		out.ScanUploadEnforced = true
	default:
		return OrgSettings{}, ErrSettingsUnverified
	}
	return out, nil
}
