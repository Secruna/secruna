// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"errors"
	"reflect"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
)

func loadKeySet(t *testing.T, doc []byte) *sign.KeySet {
	t.Helper()
	ks, err := sign.LoadKeySet(doc)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// pinnedWith returns the pinned conformance key set with change applied to its one key.
func pinnedWith(t *testing.T, change func(*Key)) *sign.KeySet {
	t.Helper()
	return loadKeySet(t, keySetWith(t, func(ks *KeySet) { change(&ks.Keys[0]) }, kidPinned))
}

// membershipCarrying seals the example membership with the pinned key, carrying the key set envelope rotation.
func membershipCarrying(t *testing.T, change func(*Membership), rotation []byte) []byte {
	t.Helper()
	m := exampleMembership(t)
	m.KeySet = rotation
	if change != nil {
		change(m)
	}
	return seal(t, kidPinned, MembershipPayloadType, mustCanon(t, m))
}

type rejectCase struct {
	name         string
	expectedType string
	env          []byte
	pinned       *sign.KeySet
	device       Identity
	want         Rejection
}

func runRejectCases(t *testing.T, cases []rejectCase) {
	t.Helper()
	now := mustTime(t, vectorNow)
	for _, tc := range cases {
		res, rej := Verify(tc.env, tc.expectedType, tc.pinned, nil, tc.device, now)
		if empty := reflect.DeepEqual(Result{}, res); rej != tc.want || !empty {
			t.Errorf("%s: rejection %q (empty result %v), want %q and no result", tc.name, rej, empty, tc.want)
		}
	}
}

// TestVerifyPinnedKeyPurposeValidityRevocation is C.5 check 2 and SEC-44: a signature counts only under a pinned
// key of purpose bundle, valid at the document's created_at or issued_at and not revoked then. The example bundle
// has created_at 2026-11-22T09:30:00.000Z, the example membership issued_at 2026-11-22T14:31:06.000Z.
func TestVerifyPinnedKeyPurposeValidityRevocation(t *testing.T) {
	t.Parallel()
	bundleEnv := signedBundle(t, exampleBundle(t))
	membershipEnv := seal(t, kidPinned, MembershipPayloadType, mustCanon(t, exampleMembership(t)))
	audit := pinnedWith(t, func(k *Key) { k.Purpose = "audit" })
	dev := paymentsDevice()
	runRejectCases(t, []rejectCase{
		{"bundle under a pinned audit key", BundlePayloadType, bundleEnv, audit, dev, SignatureInvalid},
		{"membership under a pinned audit key", MembershipPayloadType, membershipEnv, audit, dev, SignatureInvalid},
		{"bundle under a pinned licence key", BundlePayloadType, bundleEnv, pinnedWith(t, func(k *Key) { k.Purpose = "licence" }), dev, SignatureInvalid},
		{"key expired before created_at", BundlePayloadType, bundleEnv, pinnedWith(t, func(k *Key) { k.NotAfter = "2026-11-22T09:29:59.999Z" }), dev, SignatureInvalid},
		{"key not yet valid at created_at", BundlePayloadType, bundleEnv, pinnedWith(t, func(k *Key) { k.NotBefore = "2026-11-22T09:30:00.001Z" }), dev, SignatureInvalid},
		{"key revoked before created_at", BundlePayloadType, bundleEnv, pinnedWith(t, func(k *Key) { k.RevokedAt = "2026-11-20T00:00:00.000Z" }), dev, SignatureInvalid},
		{"key revoked at created_at", BundlePayloadType, bundleEnv, pinnedWith(t, func(k *Key) { k.RevokedAt = "2026-11-22T09:30:00.000Z" }), dev, SignatureInvalid},
		{"key expired before issued_at", MembershipPayloadType, membershipEnv, pinnedWith(t, func(k *Key) { k.NotAfter = "2026-11-22T14:31:05.999Z" }), dev, SignatureInvalid},
		{"key revoked before issued_at", MembershipPayloadType, membershipEnv, pinnedWith(t, func(k *Key) { k.RevokedAt = "2026-11-22T14:00:00.000Z" }), dev, SignatureInvalid},
	})

	// Controls: the same key, valid from exactly created_at and revoked one millisecond after it, is accepted.
	edge := pinnedWith(t, func(k *Key) { k.NotBefore, k.RevokedAt = "2026-11-22T09:30:00.000Z", "2026-11-22T09:30:00.001Z" })
	if _, rej := Verify(bundleEnv, BundlePayloadType, edge, nil, dev, mustTime(t, vectorNow)); rej != "" {
		t.Errorf("key valid at created_at: %q, want accepted", rej)
	}
}

// TestVerifyMembershipOrganisationAndRotation is C.5 check 4 for a membership and guard-runtime §14.5 step 6.
func TestVerifyMembershipOrganisationAndRotation(t *testing.T) {
	t.Parallel()
	const otherOrg = "org_01jcz8p4m2n6q8r0s2t4v6w8x1"
	rotation := seal(t, kidPinned, sign.KeySetPayloadType, keySetDoc(t, kidPinned, kidNext))
	foreign := seal(t, kidPinned, sign.KeySetPayloadType, keySetWith(t, func(ks *KeySet) { ks.OrgID = otherOrg }, kidPinned, kidNext))
	noOrg := seal(t, kidPinned, sign.KeySetPayloadType, keySetWith(t, func(ks *KeySet) { ks.OrgID = "" }, kidPinned, kidNext))
	auditKey := seal(t, kidPinned, sign.KeySetPayloadType, keySetWith(t, func(ks *KeySet) { ks.Keys[1].Purpose = "audit" }, kidPinned, kidNext))
	wrongType := seal(t, kidPinned, BundlePayloadType, keySetDoc(t, kidPinned, kidNext))
	pinned, dev := pinnedKeySet(t), paymentsDevice()
	runRejectCases(t, []rejectCase{
		{"membership of another organisation", MembershipPayloadType, membershipCarrying(t, func(m *Membership) { m.OrgID = otherOrg }, nil), pinned, dev, OrgMismatch},
		{"rotation to a key set of another organisation", MembershipPayloadType, membershipCarrying(t, nil, foreign), pinned, dev, OrgMismatch},
		{"rotation to a key set without organisation", MembershipPayloadType, membershipCarrying(t, nil, noOrg), pinned, dev, OrgMismatch},
		{"rotation payload changed after signing", MembershipPayloadType, membershipCarrying(t, nil, tamper(t, rotation, "-bundle-8", "-bundle-6")), pinned, dev, SignatureInvalid},
		{"rotation envelope of another payload type", MembershipPayloadType, membershipCarrying(t, nil, wrongType), pinned, dev, SchemaInvalid},
		{"rotation to a key set with an audit key", MembershipPayloadType, membershipCarrying(t, nil, auditKey), pinned, dev, SignatureInvalid},
	})
	res, rej := Verify(membershipCarrying(t, nil, rotation), MembershipPayloadType, pinned, nil, dev, mustTime(t, vectorNow))
	if rej != "" || res.KeySet == nil {
		t.Errorf("rotation of the own organisation: %q, key set %v, want accepted with a key set", rej, res.KeySet != nil)
	}
}

// TestVerifyCountLimits: the document and stage limits of C.2 are too_large in Verify, as in BuildBundle.
func TestVerifyCountLimits(t *testing.T) {
	t.Parallel()
	tooManyDocs := exampleBundle(t)
	for len(tooManyDocs.Documents) <= MaxDocuments {
		tooManyDocs.Documents = append(tooManyDocs.Documents, tooManyDocs.Documents[0])
	}
	tooManyStages := exampleBundle(t)
	for len(tooManyStages.Rollout) <= MaxStages {
		tooManyStages.Rollout = append([]Stage{tooManyStages.Rollout[0]}, tooManyStages.Rollout...)
	}
	pinned, dev := pinnedKeySet(t), paymentsDevice()
	runRejectCases(t, []rejectCase{
		{"65 documents", BundlePayloadType, signedBundle(t, tooManyDocs), pinned, dev, TooLarge},
		{"17 stages", BundlePayloadType, signedBundle(t, tooManyStages), pinned, dev, TooLarge},
	})
}

// TestStageDocumentKinds is C.5 check 6 beyond existence: a stage's org_policy is an org document, an overlay is
// the team document of the team it is listed under, and document ids are unique. Verify and BuildBundle agree.
func TestStageDocumentKinds(t *testing.T) {
	t.Parallel()
	const (
		org12       = "pv_01jd3s0a0a0a0a0a0a0a0a0a0c"
		paymentsDoc = "pv_01jd3s0a0a0a0a0a0a0a0a0a0d"
		docsDoc     = "pv_01jd3s0a0a0a0a0a0a0a0a0a0e"
	)
	with := func(change func(*Bundle)) *Bundle { b := exampleBundle(t); change(b); return b }
	for _, tc := range []struct {
		name string
		b    *Bundle
	}{
		{"org_policy names a team document", with(func(b *Bundle) { b.Rollout[0].OrgPolicy = paymentsDoc })},
		{"overlay names an org document", with(func(b *Bundle) { b.Rollout[0].Overlays[paymentsTeam] = org12 })},
		{"overlay names another team's document", with(func(b *Bundle) { b.Rollout[0].Overlays[paymentsTeam] = docsDoc })},
		{"document id repeated", with(func(b *Bundle) { b.Documents = append(b.Documents, b.Documents[0]) })},
	} {
		if _, rej := Verify(signedBundle(t, tc.b), BundlePayloadType, pinnedKeySet(t), nil, paymentsDevice(), mustTime(t, vectorNow)); rej != SchemaInvalid {
			t.Errorf("Verify, %s: %q, want %q", tc.name, rej, SchemaInvalid)
		}
		if out, err := BuildBundle(tc.b); !errors.Is(err, ErrInvalid) || out != nil {
			t.Errorf("BuildBundle, %s: %v, want %v", tc.name, err, ErrInvalid)
		}
	}
}

// TestVerifyExampleDocsMember pins C.5 check 8 for the stage a docs member selects in the example bundle: the
// docs overlay (v2) relaxes org/publish-default, which organisation policy v11 of the last stage does not mark
// relaxable (POL-E032), and its embedded tests fail. Check 8 validates the selected stage, so the bundle is
// policy_invalid for a docs member while a payments member and a member of no team accept it.
func TestVerifyExampleDocsMember(t *testing.T) {
	t.Parallel()
	env := signedBundle(t, exampleBundle(t))
	for _, tc := range []struct {
		teams []string
		want  Rejection
	}{
		{[]string{docsTeam}, PolicyInvalid},
		{[]string{paymentsTeam, docsTeam}, ""},
		{nil, ""},
	} {
		dev := paymentsDevice()
		dev.TeamIDs = tc.teams
		if _, rej := Verify(env, BundlePayloadType, pinnedKeySet(t), nil, dev, mustTime(t, vectorNow)); rej != tc.want {
			t.Errorf("teams %v: %q, want %q", tc.teams, rej, tc.want)
		}
	}
}

// TestExamplesInEveryBuild is acceptance criterion 1 without the tag testkeys: the signatures of the design
// examples verify under test-keyset.json at the documents' own times (sign.Verify does not refuse test keys),
// the tampered example fails with a signature mismatch, and the verified example payloads, sealed with the
// unmarked conformance key, pass every check of Verify with the results of criteria 1 and 4.
func TestExamplesInEveryBuild(t *testing.T) {
	t.Parallel()
	ks := loadKeySet(t, readFile(t, examplesDir+"test-keyset.json"))
	open := func(file, at string) ([]byte, error) {
		env, err := sign.ParseEnvelope(readFile(t, examplesDir+file))
		if err != nil {
			t.Fatal(err)
		}
		payload, _, err := sign.Verify(env, ks, sign.PurposeBundle, mustTime(t, at))
		return payload, err
	}
	bundlePayload, err := open("bundle.dsse.json", exampleBundle(t).CreatedAt)
	if err != nil {
		t.Fatalf("bundle.dsse.json: %v", err)
	}
	membershipPayload, err := open("membership.dsse.json", exampleMembership(t).IssuedAt)
	if err != nil {
		t.Fatalf("membership.dsse.json: %v", err)
	}
	if _, err := open("bundle.tampered.dsse.json", exampleBundle(t).CreatedAt); !errors.Is(err, sign.ErrSignatureMismatch) {
		t.Errorf("bundle.tampered.dsse.json: %v, want %v", err, sign.ErrSignatureMismatch)
	}

	now := mustTime(t, vectorNow)
	res, rej := Verify(seal(t, kidPinned, BundlePayloadType, bundlePayload), BundlePayloadType, pinnedKeySet(t), nil, paymentsDevice(), now)
	if rej != "" || !reflect.DeepEqual(exampleBundle(t), res.Bundle) || res.Stage == nil || res.Stage.Index != 0 || res.Stage.Mode != "enforce" {
		t.Errorf("example bundle payload: rejection %q, stage %+v; want accepted, equal to bundle.json, stage 1 in enforce", rej, res.Stage)
	}
	res, rej = Verify(seal(t, kidPinned, MembershipPayloadType, membershipPayload), MembershipPayloadType, pinnedKeySet(t), nil, paymentsDevice(), now)
	if rej != "" || !reflect.DeepEqual(exampleMembership(t), res.Membership) {
		t.Errorf("example membership payload: rejection %q; want accepted and equal to membership.json", rej)
	}
}
