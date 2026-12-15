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

// ReadOrgSettings returns the organisation's enforcement settings for the device enrolled in home. They are read
// only from the held membership, after its signature against the pinned key set, its organisation and its device
// were checked at this call; no other copy is kept. Sync writes a membership only after it verified, so a forged
// or expired document offered by the network leaves the held one, and with it the last verified settings, in
// place; the held membership keeps its settings after valid_until. A device without a held membership has no
// enforcement. An enrolment or a held membership that cannot be read or verified, and a scan_upload value this
// version does not know, are ErrSettingsUnverified with no settings.
func ReadOrgSettings(ctx context.Context, home string) (OrgSettings, error) {
	device, err := ReadDevice(ctx, home)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	pinned, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return OrgSettings{}, ErrSettingsUnverified
	}
	data, err := readFile(ctx, home, membershipFile)
	if errors.Is(err, os.ErrNotExist) {
		return OrgSettings{}, nil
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
