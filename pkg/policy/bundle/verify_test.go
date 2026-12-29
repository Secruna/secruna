// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/sign"
)

func pinnedKeySet(t *testing.T) *sign.KeySet {
	t.Helper()
	ks, err := sign.LoadKeySet(keySetDoc(t, kidPinned))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// testBuiltin returns the built-in layer the embedded tests of a verified bundle run with (check 8):
// the one of the policy self-tests. nil when it cannot be read, which fails every bundle.
func testBuiltin() *policy.Document {
	data, err := os.ReadFile("../testdata/selftest/builtin.yaml")
	if err != nil {
		return nil
	}
	d, err := policy.Parse(data, policy.Options{File: "builtin.yaml", Layer: policy.LayerBuiltin})
	if err != nil {
		return nil
	}
	return d
}

func paymentsDevice() Identity {
	return Identity{OrgID: exampleOrg, DeviceID: exampleDevice, TeamIDs: []string{paymentsTeam}, GuardVersion: "0.1.0", Builtin: testBuiltin()}
}

// signedBundle seals the canonical form of b with the pinned conformance key, without the checks of BuildBundle.
func signedBundle(t *testing.T, b *Bundle) []byte {
	t.Helper()
	return seal(t, kidPinned, BundlePayloadType, mustCanon(t, b))
}

// bigDocuments sets n documents of size bytes each (a two-byte character repeated) and points the stages at them.
func bigDocuments(b *Bundle, n, size int) {
	b.Documents = nil
	for i := range n {
		content := "# " + strings.Repeat("é", (size-2)/2)
		b.Documents = append(b.Documents, Document{
			ID: fmt.Sprintf("pv_%026d", i), PolicyID: "pol_01jd0b0a0a0a0a0a0a0a0a0a0a",
			Kind: "org", Version: 1, SHA256: policy.Digest([]byte(content)), Content: content,
		})
	}
	b.Rollout = []Stage{{Teams: Teams{All: true}, OrgPolicy: b.Documents[0].ID, Overlays: map[string]string{}, Mode: "observe"}}
}

// TestVerifyRejects covers the cases of C.5 beyond the conformance table; every one is fail-closed.
func TestVerifyRejects(t *testing.T) {
	t.Parallel()
	now := mustTime(t, vectorNow)
	newer := exampleBundle(t)
	newer.BundleVersion = 13
	lastNotAll := exampleBundle(t)
	lastNotAll.Rollout[1].Teams = Teams{IDs: []string{docsTeam}}
	dangling := exampleBundle(t)
	dangling.Rollout[1].Overlays[docsTeam] = "pv_01jd3s0a0a0a0a0a0a0a0a0a0z"
	oversized := exampleBundle(t)
	bigDocuments(oversized, 5, 230<<10)
	bigDoc := exampleBundle(t)
	bigDocuments(bigDoc, 1, MaxDocumentBytes+2)
	strangerRotation := exampleMembership(t)
	strangerRotation.KeySet = seal(t, kidStranger, sign.KeySetPayloadType, keySetDoc(t, kidStranger))
	oldDevice := paymentsDevice()
	oldDevice.GuardVersion = "0.0.9"
	devBuild := paymentsDevice()
	devBuild.GuardVersion = "0.1.0-dev"

	for _, tc := range []struct {
		name         string
		expectedType string
		env          []byte
		pinned       *sign.KeySet
		held         *Bundle
		device       Identity
		want         Rejection
	}{
		{"lower bundle_version than held", BundlePayloadType, signedBundle(t, exampleBundle(t)), pinnedKeySet(t), newer, paymentsDevice(), Rollback},
		{"last stage is not all", BundlePayloadType, signedBundle(t, lastNotAll), pinnedKeySet(t), nil, paymentsDevice(), SchemaInvalid},
		{"stage names a missing document", BundlePayloadType, signedBundle(t, dangling), pinnedKeySet(t), nil, paymentsDevice(), SchemaInvalid},
		{"payload above 1 MiB", BundlePayloadType, signedBundle(t, oversized), pinnedKeySet(t), nil, paymentsDevice(), TooLarge},
		{"document above 256 KiB", BundlePayloadType, signedBundle(t, bigDoc), pinnedKeySet(t), nil, paymentsDevice(), TooLarge},
		{
			"rotation signed by an unknown key", MembershipPayloadType, seal(t, kidPinned, MembershipPayloadType, mustCanon(t, strangerRotation)),
			pinnedKeySet(t), nil, paymentsDevice(), UnknownKey,
		},
		{"no pinned key set", BundlePayloadType, signedBundle(t, exampleBundle(t)), nil, nil, paymentsDevice(), UnknownKey},
		{"not an envelope", BundlePayloadType, []byte(`{"payload":`), pinnedKeySet(t), nil, paymentsDevice(), SchemaInvalid},
		{
			"key set envelope instead of a bundle", BundlePayloadType, seal(t, kidPinned, sign.KeySetPayloadType, keySetDoc(t, kidPinned)),
			pinnedKeySet(t), nil, paymentsDevice(), SchemaInvalid,
		},
		{"binary below min_guard_version", BundlePayloadType, signedBundle(t, exampleBundle(t)), pinnedKeySet(t), nil, oldDevice, UnsupportedVersion},
		{"binary version not MAJOR.MINOR.PATCH", BundlePayloadType, signedBundle(t, exampleBundle(t)), pinnedKeySet(t), nil, devBuild, UnsupportedVersion},
		{"no device organisation", BundlePayloadType, signedBundle(t, exampleBundle(t)), pinnedKeySet(t), nil, Identity{GuardVersion: "0.1.0"}, OrgMismatch},
	} {
		res, rej := Verify(tc.env, tc.expectedType, tc.pinned, tc.held, tc.device, now)
		if rej != tc.want || res.Bundle != nil || res.Membership != nil || res.Payload != nil || res.KeySet != nil {
			t.Errorf("%s: rejection %q with result %+v, want %q and no result", tc.name, rej, res, tc.want)
		}
	}

	// A higher version than the held bundle is accepted.
	older := exampleBundle(t)
	older.BundleVersion = 11
	if _, rej := Verify(signedBundle(t, exampleBundle(t)), BundlePayloadType, pinnedKeySet(t), older, paymentsDevice(), now); rej != "" {
		t.Errorf("higher version than held: %q, want accepted", rej)
	}
}

// TestVerifyNamesNeedRelease: a bundle whose documents carry rule names states min_guard_version 0.1.7, the first
// release that knows the keys. Every earlier release refuses it whole (check 7), so the device keeps its held
// bundle; the same documents without names, at the old minimum, are accepted by all of them.
func TestVerifyNamesNeedRelease(t *testing.T) {
	t.Parallel()
	const id = "  - id: push-protected-branch\n"
	const names = "    title: \"Push to a protected branch\"\n    description: \"The team confirms a push to a protected branch.\"\n"
	named := exampleBundle(t)
	named.MinGuardVersion = "0.1.7"
	changed := 0
	for i, d := range named.Documents {
		content := strings.Replace(d.Content, id, id+names, 1)
		if content != d.Content {
			changed++
		}
		named.Documents[i].Content, named.Documents[i].SHA256 = content, policy.Digest([]byte(content))
	}
	if changed != 1 {
		t.Fatalf("%d documents carry a rule name, want the organisation document of the first stage only", changed)
	}
	withNames, plain := signedBundle(t, named), signedBundle(t, exampleBundle(t))
	held := exampleBundle(t)
	held.BundleVersion--

	for _, tc := range []struct {
		release string
		want    Rejection // of the bundle with rule names
	}{
		{"0.1.0", UnsupportedVersion},
		{"0.1.1", UnsupportedVersion},
		{"0.1.2", UnsupportedVersion},
		{"0.1.3", UnsupportedVersion},
		{"0.1.4", UnsupportedVersion},
		{"0.1.5", UnsupportedVersion},
		{"0.1.6", UnsupportedVersion},
		{"0.1.7", ""},
		{"0.1.8", ""},
		{"0.2.0", ""},
	} {
		device := paymentsDevice()
		device.GuardVersion = tc.release
		res, rej := Verify(withNames, BundlePayloadType, pinnedKeySet(t), held, device, mustTime(t, vectorNow))
		if rej != tc.want || (res.Bundle == nil) != (tc.want != "") {
			t.Errorf("release %s, rule names: rejection %q, bundle returned %v; want %q", tc.release, rej, res.Bundle != nil, tc.want)
		}
		if _, rej = Verify(plain, BundlePayloadType, pinnedKeySet(t), held, device, mustTime(t, vectorNow)); rej != "" {
			t.Errorf("release %s, no rule names: rejection %q, want accepted", tc.release, rej)
		}
	}
}

// TestBuildBundleLimits: the limits of C.2 and the structure checks are enforced when building.
func TestBuildBundleLimits(t *testing.T) {
	t.Parallel()
	tooManyDocs := exampleBundle(t)
	for len(tooManyDocs.Documents) <= MaxDocuments {
		tooManyDocs.Documents = append(tooManyDocs.Documents, tooManyDocs.Documents[0])
	}
	tooManyStages := exampleBundle(t)
	for len(tooManyStages.Rollout) <= MaxStages {
		tooManyStages.Rollout = append([]Stage{tooManyStages.Rollout[0]}, tooManyStages.Rollout...)
	}
	bigPayload := exampleBundle(t)
	bigDocuments(bigPayload, 5, 230<<10)
	bigDoc := exampleBundle(t)
	bigDocuments(bigDoc, 1, MaxDocumentBytes+2)
	badHash := exampleBundle(t)
	badHash.Documents[0].SHA256 = "sha256:" + strings.Repeat("1", 64)
	lastNotAll := exampleBundle(t)
	lastNotAll.Rollout[1].Teams = Teams{IDs: []string{docsTeam}}

	for _, tc := range []struct {
		name string
		b    *Bundle
		want error
	}{
		{"65 documents", tooManyDocs, ErrTooLarge},
		{"17 stages", tooManyStages, ErrTooLarge},
		{"payload above 1 MiB", bigPayload, ErrTooLarge},
		{"document above 256 KiB", bigDoc, ErrTooLarge},
		{"sha256 does not match", badHash, ErrInvalid},
		{"last stage is not all", lastNotAll, ErrInvalid},
		{"nil", nil, ErrInvalid},
	} {
		if out, err := BuildBundle(tc.b); !errors.Is(err, tc.want) || out != nil {
			t.Errorf("%s: %v, want %v and no payload", tc.name, err, tc.want)
		}
	}
	at256 := exampleBundle(t)
	bigDocuments(at256, 1, MaxDocumentBytes)
	if _, err := BuildBundle(at256); err != nil {
		t.Errorf("a document of exactly 256 KiB: %v", err)
	}
}

// TestVerifySizeBoundaries (C.2, C.5 check 1): a payload of exactly 1 MiB in the largest envelope that
// conventions §5.1 allows (16 signatures, each with the longest key id and the longest ECDSA P-256 signature) is
// accepted; one more payload byte, or one byte of envelope text above maxEnvelopeBytes, is too_large.
func TestVerifySizeBoundaries(t *testing.T) {
	t.Parallel()
	pinned, dev, now := pinnedKeySet(t), paymentsDevice(), mustTime(t, vectorNow)
	// withPayloadSize is the example bundle with documents that no stage names, filled up to a payload of size bytes.
	withPayloadSize := func(size int) []byte {
		b := exampleBundle(t)
		fill := func(i, n int) Document {
			content := strings.Repeat("a", n)
			return Document{
				ID: fmt.Sprintf("pv_%026d", i), PolicyID: "pol_01jd0b0a0a0a0a0a0a0a0a0a0a",
				Kind: "org", Version: 1, SHA256: policy.Digest([]byte(content)), Content: content,
			}
		}
		for i := range 3 {
			b.Documents = append(b.Documents, fill(i, MaxDocumentBytes))
		}
		b.Documents = append(b.Documents, fill(3, 0))
		last := len(b.Documents) - 1
		b.Documents[last] = fill(3, size-len(mustCanon(t, b)))
		payload := mustCanon(t, b)
		if len(payload) != size {
			t.Fatalf("payload of %d bytes, want %d", len(payload), size)
		}
		return seal(t, kidPinned, BundlePayloadType, payload)
	}
	largest := withSignatures(t, withPayloadSize(MaxPayloadBytes), 15)
	for _, tc := range []struct {
		name string
		env  []byte
		want Rejection
	}{
		{"payload of 1 MiB with 16 signatures", largest, ""},
		{"payload of 1 MiB and one byte", withPayloadSize(MaxPayloadBytes + 1), TooLarge},
		{"envelope text at the limit", padTo(largest, maxEnvelopeBytes), ""},
		{"envelope text one byte above the limit", padTo(largest, maxEnvelopeBytes+1), TooLarge},
	} {
		if res, rej := Verify(tc.env, BundlePayloadType, pinned, nil, dev, now); rej != tc.want || (res.Bundle != nil) != (tc.want == "") {
			t.Errorf("%s: rejection %q (bundle %v), want %q", tc.name, rej, res.Bundle != nil, tc.want)
		}
	}
}

// withSignatures adds n signatures of unknown keys to env, each with a key id of 96 characters and 72 bytes, the
// longest DER form of an ECDSA P-256 signature.
func withSignatures(t *testing.T, env []byte, n int) []byte {
	t.Helper()
	type signature struct {
		KeyID string `json:"keyid"`
		Sig   []byte `json:"sig"`
	}
	var e struct {
		PayloadType string      `json:"payloadType"`
		Payload     string      `json:"payload"`
		Signatures  []signature `json:"signatures"`
	}
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		e.Signatures = append(e.Signatures, signature{KeyID: fmt.Sprintf("%096d", i), Sig: make([]byte, 72)})
	}
	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// padTo appends spaces to env up to size bytes.
func padTo(env []byte, size int) []byte {
	return append(slices.Clone(env), bytes.Repeat([]byte(" "), size-len(env))...)
}

// TestVerifyStageModeLeavesEmbeddedTests (C.5 check 8, C.5.1): the embedded tests run under the modes the documents
// are written with, not under the stage mode. Organisation policy v11 observes and its tests expect
// `enforced: false`; it stays valid when its stage is promoted to enforce. A test that is wrong under the
// document's own mode is policy_invalid in either stage mode.
func TestVerifyStageModeLeavesEmbeddedTests(t *testing.T) {
	t.Parallel()
	pinned, dev, now := pinnedKeySet(t), paymentsDevice(), mustTime(t, vectorNow)
	dev.TeamIDs = nil // the last stage, organisation policy v11
	for _, mode := range []string{"observe", "enforce"} {
		b := exampleBundle(t)
		b.Rollout[1].Mode = mode
		res, rej := Verify(signedBundle(t, b), BundlePayloadType, pinned, nil, dev, now)
		if rej != "" || res.Stage == nil || res.Stage.Index != 1 || res.Stage.Mode != mode {
			t.Errorf("stage mode %s: rejection %q, stage %+v, want the last stage accepted", mode, rej, res.Stage)
		}

		i := slices.IndexFunc(b.Documents, func(d Document) bool { return d.ID == b.Rollout[1].OrgPolicy })
		d := &b.Documents[i]
		wrong := strings.Replace(d.Content, "enforced: false", "enforced: true", 1)
		if wrong == d.Content {
			t.Fatal("organisation policy v11 has no test that expects enforced: false")
		}
		d.Content, d.SHA256 = wrong, policy.Digest([]byte(wrong))
		if _, rej := Verify(signedBundle(t, b), BundlePayloadType, pinned, nil, dev, now); rej != PolicyInvalid {
			t.Errorf("stage mode %s with a wrong embedded test: %q, want %q", mode, rej, PolicyInvalid)
		}
	}
}
