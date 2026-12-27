// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// Rejection is a rejection value of policy-language C.5. The empty value means accepted.
type Rejection string

// The rejection values of policy-language C.5.
const (
	SchemaInvalid      Rejection = "schema_invalid"
	TooLarge           Rejection = "too_large"
	UnknownKey         Rejection = "unknown_key"
	SignatureInvalid   Rejection = "signature_invalid"
	OrgMismatch        Rejection = "org_mismatch"
	DeviceMismatch     Rejection = "device_mismatch"
	MembershipExpired  Rejection = "membership_expired"
	Rollback           Rejection = "rollback"
	HashMismatch       Rejection = "hash_mismatch"
	UnsupportedVersion Rejection = "unsupported_version"
	PolicyInvalid      Rejection = "policy_invalid"
)

// maxEnvelopeBytes bounds the envelope text before it is parsed: the base64 form of a payload of
// MaxPayloadBytes and 64 KiB for the rest. The design states no envelope limit; the margin is chosen here. The
// most that the rest needs is under 4 KiB: 16 signatures (the limit of sign.ParseEnvelope), each with a key id of
// at most 96 characters and 96 characters of base64 (72 bytes, the longest DER form of ECDSA P-256). What remains
// is for white space. A larger payload is refused again after decoding.
const maxEnvelopeBytes = (MaxPayloadBytes+2)/3*4 + 64<<10

// timeLayout is the timestamp form of the schemas.
const timeLayout = "2006-01-02T15:04:05.000Z"

// supportedPolicyLanguage is the policy language version this package validates (Part A).
const supportedPolicyLanguage = 1

// Identity is what the verifying device knows about itself.
type Identity struct {
	OrgID        string           // the enrolled organisation
	DeviceID     string           // this device
	TeamIDs      []string         // team ids of the last verified membership document, for stage selection
	GuardVersion string           // MAJOR.MINOR.PATCH of this binary, without a pre-release suffix (check 7)
	Builtin      *policy.Document // the built-in layer the embedded tests run with (check 8); nil is none
}

// Result is an accepted document. Exactly one of Bundle and Membership is set.
type Result struct {
	PayloadType string
	Payload     []byte // the verified canonical payload
	KeyID       string // the key whose signature was accepted
	Bundle      *Bundle
	Stage       *Selection // the stage of a bundle selected for the device
	Membership  *Membership
	// KeySet is the new pinned key set announced by a membership document (guard-runtime §14.5 step 6);
	// nil when the membership carries none.
	KeySet *sign.KeySet
}

// Selection is the stage a device selects (policy-language C.5.1).
type Selection struct {
	Index     int        // position in rollout, from 0
	OrgPolicy Document   // documents[stage.org_policy]
	Overlays  []Document // the overlays of the device's teams, ordered by team id
	Mode      string     // the stage mode, which replaces the document modes
}

// Verify performs the device verification of policy-language C.5 on the text of a DSSE envelope of a bundle
// or a membership document, against the pinned key set, the held (last verified) bundle, the device and the
// time now. expectedType must be BundlePayloadType or MembershipPayloadType, chosen by the caller for the
// requested document, independently of the envelope. It returns the accepted document and "", or an empty
// Result and the rejection value of the first failed check: (1) the envelope parses, its payload type matches
// expectedType and the payload is at most
// 1 MiB; (2) a signature verifies under a pinned bundle key valid at the document's created_at or issued_at
// (sign.Accept); (3) the payload matches its schema; (4) the organisation, for a membership the device,
// valid_until after issued_at (schema_invalid) and valid_until after now; for a bundle (5) bundle_version above
// the held one, or equal with a byte-identical payload; (6) the limits of C.2 (counts are too_large even though the schema bounds them), the sha256 of every
// document, unique document ids, the documents the stages name and their kinds, and a last stage "all"; (7) the
// policy language and min_guard_version against device.GuardVersion; (8) the documents of the stage selected for
// device.TeamIDs validate and their embedded tests pass. Check 8 holds for those teams only: when the teams of
// the membership change, the caller verifies the held bundle again. A membership that carries a key set is
// accepted only when the key set verifies under the pinned key set (guard-runtime §14.5 step 6) and names the
// device's organisation; Result.KeySet is then the key set to pin. Verify reads no clock, file or network.
func Verify(envelope []byte, expectedType string, pinned *sign.KeySet, held *Bundle, device Identity, now time.Time) (Result, Rejection) {
	res, rej := verify(envelope, expectedType, pinned, held, device, now)
	if rej != "" {
		return Result{}, rej
	}
	return res, ""
}

func verify(envelope []byte, expectedType string, pinned *sign.KeySet, held *Bundle, device Identity, now time.Time) (Result, Rejection) {
	if len(envelope) > maxEnvelopeBytes {
		return Result{}, TooLarge
	}
	env, err := sign.ParseEnvelope(envelope)
	if err != nil {
		return Result{}, rejection(err)
	}
	typ := env.PayloadType()
	schemaName := map[string]string{BundlePayloadType: bundleSchemaName, MembershipPayloadType: membershipSchemaName}[typ]
	if schemaName == "" || typ != expectedType {
		return Result{}, SchemaInvalid
	}
	if pinned == nil {
		return Result{}, UnknownKey
	}
	payload, keyID, err := sign.Accept(env, pinned)
	if err != nil {
		return Result{}, rejection(err)
	}
	if len(payload) > MaxPayloadBytes {
		return Result{}, TooLarge
	}
	if typ == BundlePayloadType {
		var counts struct{ Documents, Rollout []json.RawMessage }
		if json.Unmarshal(payload, &counts) == nil && !countsWithinLimits(len(counts.Documents), len(counts.Rollout)) {
			return Result{}, TooLarge
		}
	}
	if schema.Validate(schemaName, payload) != nil {
		return Result{}, SchemaInvalid
	}
	res := Result{PayloadType: typ, Payload: payload, KeyID: keyID}
	if typ == MembershipPayloadType {
		return verifyMembership(res, pinned, device, now)
	}
	return verifyBundle(res, held, device)
}

func verifyBundle(res Result, held *Bundle, device Identity) (Result, Rejection) {
	var b Bundle
	if !decode(res.Payload, &b) {
		return Result{}, SchemaInvalid
	}
	if b.OrgID != device.OrgID {
		return Result{}, OrgMismatch
	}
	if held != nil {
		if b.BundleVersion < held.BundleVersion {
			return Result{}, Rollback
		}
		if b.BundleVersion == held.BundleVersion {
			heldPayload, err := canon.Marshal(held)
			if err != nil || !bytes.Equal(heldPayload, res.Payload) {
				return Result{}, Rollback
			}
		}
	}
	if rej := checkStructure(&b); rej != "" {
		return Result{}, rej
	}
	if b.PolicyLanguage != supportedPolicyLanguage || !versionAtLeast(device.GuardVersion, b.MinGuardVersion) {
		return Result{}, UnsupportedVersion
	}
	sel, ok := Select(&b, device.TeamIDs)
	if !ok {
		return Result{}, SchemaInvalid
	}
	inputs := []policy.Input{{Data: []byte(sel.OrgPolicy.Content), File: sel.OrgPolicy.ID, Layer: policy.LayerOrg}}
	for _, d := range sel.Overlays {
		inputs = append(inputs, policy.Input{Data: []byte(d.Content), File: d.ID, Layer: policy.LayerTeam, Team: d.TeamName})
	}
	if !policy.Validate(inputs, policy.CheckOptions{Builtin: device.Builtin, Enrolled: true}).Valid {
		return Result{}, PolicyInvalid
	}
	res.Bundle, res.Stage = &b, &sel
	return res, ""
}

func verifyMembership(res Result, pinned *sign.KeySet, device Identity, now time.Time) (Result, Rejection) {
	var m Membership
	if !decode(res.Payload, &m) {
		return Result{}, SchemaInvalid
	}
	if m.OrgID != device.OrgID {
		return Result{}, OrgMismatch
	}
	if m.DeviceID != device.DeviceID {
		return Result{}, DeviceMismatch
	}
	until, ok := validUntil(&m)
	if !ok {
		return Result{}, SchemaInvalid
	}
	if !now.Before(until) {
		return Result{}, MembershipExpired
	}
	if len(m.KeySet) > 0 {
		env, err := sign.ParseEnvelope(m.KeySet)
		if err != nil {
			return Result{}, rejection(err)
		}
		if res.KeySet, err = sign.VerifyRotation(pinned, env); err != nil {
			return Result{}, rejection(err)
		}
		if keySetOrg(m.KeySet) != device.OrgID {
			return Result{}, OrgMismatch
		}
	}
	res.Membership = &m
	return res, ""
}

// Select returns the stage of b for a device whose teams are teamIDs (policy-language C.5.1): the first
// stage whose teams is a list containing one of teamIDs, otherwise the last stage; its organisation document,
// the overlays of the device's teams ordered by team id, and its mode. The order and repetitions of teamIDs do
// not matter. It returns false when b has no stage or a stage names a document that b does not hold.
func Select(b *Bundle, teamIDs []string) (Selection, bool) {
	if b == nil || len(b.Rollout) == 0 {
		return Selection{}, false
	}
	teams := slices.Compact(slices.Sorted(slices.Values(teamIDs)))
	member := func(id string) bool { _, ok := slices.BinarySearch(teams, id); return ok }
	index := len(b.Rollout) - 1
	for i, s := range b.Rollout {
		if !s.Teams.All && slices.ContainsFunc(s.Teams.IDs, member) {
			index = i
			break
		}
	}
	stage := b.Rollout[index]
	org, ok := document(b, stage.OrgPolicy)
	if !ok {
		return Selection{}, false
	}
	sel := Selection{Index: index, OrgPolicy: org, Mode: stage.Mode}
	for _, team := range teams {
		id, listed := stage.Overlays[team]
		if !listed {
			continue
		}
		d, ok := document(b, id)
		if !ok {
			return Selection{}, false
		}
		sel.Overlays = append(sel.Overlays, d)
	}
	return sel, true
}

func document(b *Bundle, id string) (Document, bool) {
	i := slices.IndexFunc(b.Documents, func(d Document) bool { return d.ID == id })
	if i < 0 {
		return Document{}, false
	}
	return b.Documents[i], true
}

// rejection maps an error of pkg/sign to its rejection value; an unclassified error is signature_invalid.
func rejection(err error) Rejection {
	if r := Rejection(sign.Rejection(err)); r != "" {
		return r
	}
	return SignatureInvalid
}

// keySetOrg returns the org_id of the key set in a key set envelope that sign.ParseEnvelope accepted and
// sign.VerifyRotation verified, so the payload read here is the authenticated one; "" when there is none.
func keySetOrg(envelope []byte) string {
	var env struct {
		Payload []byte `json:"payload"`
	}
	var ks KeySet
	if json.Unmarshal(envelope, &env) != nil || !decode(env.Payload, &ks) {
		return ""
	}
	return ks.OrgID
}

// decode reads a payload that matched its schema into v, refusing unknown members.
func decode(payload []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}

// versionAtLeast reports whether have and want are MAJOR.MINOR.PATCH and have is not below want. Any other
// form is not supported.
func versionAtLeast(have, want string) bool {
	h, okH := parseVersion(have)
	w, okW := parseVersion(want)
	return okH && okW && slices.Compare(h, w) >= 0
}

func parseVersion(s string) ([]int, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, false
	}
	out := make([]int, 0, 3)
	for _, p := range parts {
		if p == "" || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
