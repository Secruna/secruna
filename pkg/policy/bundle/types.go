// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Schema names of the three documents (policy-language C.1).
const (
	BundleSchema     = "secruna.bundle/v1"
	MembershipSchema = "secruna.membership/v1"
	KeySetSchema     = "secruna.keyset/v1"
)

// DSSE payload types of the signed documents (policy-language C.1).
const (
	BundlePayloadType     = "application/vnd.secruna.bundle.v1+json"
	MembershipPayloadType = "application/vnd.secruna.membership.v1+json"
)

// Bundle is a secruna.bundle/v1 document (policy-language C.2).
type Bundle struct {
	Schema          string     `json:"schema"`
	ID              string     `json:"id,omitempty"`
	OrgID           string     `json:"org_id"`
	BundleVersion   int64      `json:"bundle_version"`
	CreatedAt       string     `json:"created_at"`
	PublishedBy     string     `json:"published_by"`
	ChangeComment   string     `json:"change_comment"`
	RollbackOf      *int64     `json:"rollback_of,omitempty"`
	PolicyLanguage  int        `json:"policy_language"`
	MinGuardVersion string     `json:"min_guard_version"`
	ApproverGroups  []string   `json:"approver_groups"`
	Documents       []Document `json:"documents"`
	Rollout         []Stage    `json:"rollout"`
}

// Document is one policy document version of a bundle.
type Document struct {
	ID       string `json:"id"`
	PolicyID string `json:"policy_id"`
	Kind     string `json:"kind"` // org or team
	TeamID   string `json:"team_id,omitempty"`
	TeamName string `json:"team_name,omitempty"`
	Version  int64  `json:"version"`
	SHA256   string `json:"sha256"` // sha256:<hex> of the UTF-8 content
	Content  string `json:"content"`
}

// Stage is one rollout stage (policy-language C.5.1).
type Stage struct {
	Teams     Teams             `json:"teams"`
	OrgPolicy string            `json:"org_policy"`
	Overlays  map[string]string `json:"overlays"` // team id -> document id
	Mode      string            `json:"mode"`     // observe or enforce
}

// Teams is the teams member of a stage: the string "all" or a list of team ids.
type Teams struct {
	All bool
	IDs []string
}

var errTeams = errors.New("bundle: teams is neither \"all\" nor a list of team ids")

// MarshalJSON writes "all" or the list of ids.
func (t Teams) MarshalJSON() ([]byte, error) {
	if t.All {
		return []byte(`"all"`), nil
	}
	if t.IDs == nil {
		return []byte("[]"), nil
	}
	b, err := json.Marshal(t.IDs)
	if err != nil {
		return nil, errTeams
	}
	return b, nil
}

// UnmarshalJSON reads "all" or a list of ids; anything else is an error.
func (t *Teams) UnmarshalJSON(b []byte) error {
	*t = Teams{}
	if bytes.Equal(bytes.TrimSpace(b), []byte(`"all"`)) {
		t.All = true
		return nil
	}
	if json.Unmarshal(b, &t.IDs) != nil || t.IDs == nil {
		return errTeams
	}
	return nil
}

// Membership is a secruna.membership/v1 document (policy-language C.3).
type Membership struct {
	Schema        string          `json:"schema"`
	OrgID         string          `json:"org_id"`
	DeviceID      string          `json:"device_id"`
	UserID        string          `json:"user_id"`
	UserDisplay   *string         `json:"user_display,omitempty"` // nil when absent; the schema allows ""
	Teams         []Team          `json:"teams"`
	IssuedAt      string          `json:"issued_at"`
	ValidUntil    string          `json:"valid_until"`
	BundleVersion int64           `json:"bundle_version"`
	Settings      Settings        `json:"settings"`
	Policy        *PolicySettings `json:"policy,omitempty"`
	KeySet        json.RawMessage `json:"keyset,omitempty"` // DSSE envelope of a new key set (C.7)
}

// Team is one team of the membership document.
type Team struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Settings are the organisation settings carried by a membership document.
type Settings struct {
	// ScanUpload is user_choice when absent from an older membership.
	ScanUpload string `json:"scan_upload,omitempty"`
	// GuardRequired preserves explicit false; nil means false for an older membership.
	GuardRequired           *bool  `json:"guard_required,omitempty"`
	PolicyFetchIntervalS    int    `json:"policy_fetch_interval_s"`
	MaxUploadDetail         string `json:"max_upload_detail"`
	MinGuardVersion         string `json:"min_guard_version"`
	RefuseApprovalsBelowMin bool   `json:"refuse_approvals_below_min"`
	EmergencyBlockedUntil   string `json:"emergency_blocked_until,omitempty"`
}

// PolicySettings are the organisation policy settings of a membership document (SEC-159).
type PolicySettings struct {
	MaxAgeHours *int `json:"max_age_hours,omitempty"`
}

// KeySet is the wire form of a secruna.keyset/v1 document (policy-language C.4). Verification uses the
// parsed form of pkg/sign; this type is for building and reading the document.
type KeySet struct {
	Schema   string `json:"schema"`
	OrgID    string `json:"org_id,omitempty"`
	IssuedAt string `json:"issued_at,omitempty"`
	Note     string `json:"note,omitempty"`
	Keys     []Key  `json:"keys"`
}

// Key is one public key of a key set.
type Key struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`     // ed25519 or ecdsa-p256-sha256
	Purpose   string `json:"purpose"` // bundle, audit, feed or licence
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	RevokedAt string `json:"revoked_at,omitempty"`
}
