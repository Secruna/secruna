// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"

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
// device identity again. Only Sync replaces that snapshot and the held membership, after full verification
// including expiry; damage or replacement of the held membership cannot change the settings. When the snapshot is
// missing or no longer verifies, the held membership, verified again here, keeps the last verified settings.
// Retained settings survive valid_until. When neither copy verifies the result is ErrSettingsUnverified, never
// permission to opt out. This read changes no files.
func ReadOrgSettings(ctx context.Context, home string) (OrgSettings, error) {
	device, err := ReadDevice(ctx, home)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	pinned, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	for _, name := range []string{settingsFile, membershipFile} {
		if s, err := verifiedSettings(ctx, home, name, device, pinned); err == nil {
			return s, nil
		}
	}
	return OrgSettings{}, ErrSettingsUnverified
}

// verifiedSettings reads the settings of one signed membership copy in home after checking its signature against
// pinned and its organisation and device against the enrolment.
func verifiedSettings(ctx context.Context, home, name string, device Device, pinned *sign.KeySet) (OrgSettings, error) {
	data, err := readFile(ctx, home, name)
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
