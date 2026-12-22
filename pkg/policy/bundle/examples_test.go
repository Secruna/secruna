// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"reflect"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// TestExamples is acceptance criterion 1 on the design examples of docs/examples/bundle. They are
// signed with a marked test key: a build with the tag testkeys accepts them; a release build (no tag) refuses
// the test key with signature_invalid (SEC-7, ADR 0012). Run both:
//
//	tools/go test -tags testkeys ./pkg/policy/bundle -run TestExamples -v
//	tools/go test ./pkg/policy/bundle -run TestExamples -v
func TestExamples(t *testing.T) {
	t.Parallel()
	ks, err := sign.LoadKeySet(readFile(t, examplesDir+"test-keyset.json"))
	if err != nil {
		t.Fatal(err)
	}
	device := Identity{OrgID: exampleOrg, DeviceID: exampleDevice, TeamIDs: []string{paymentsTeam}, GuardVersion: "0.1.0", Builtin: testBuiltin()}
	now := mustTime(t, vectorNow)
	accepted := Rejection("")
	if !keysets.TestKeys {
		accepted = SignatureInvalid
	}
	for _, tc := range []struct {
		file         string
		expectedType string
		want         Rejection
	}{
		{"bundle.dsse.json", BundlePayloadType, accepted},
		{"membership.dsse.json", MembershipPayloadType, accepted},
		{"bundle.tampered.dsse.json", BundlePayloadType, SignatureInvalid},
	} {
		res, rej := Verify(readFile(t, examplesDir+tc.file), tc.expectedType, ks, nil, device, now)
		t.Logf("%s: testkeys=%v rejection=%q key=%q", tc.file, keysets.TestKeys, rej, res.KeyID)
		if rej != tc.want {
			t.Errorf("%s: rejection %q, want %q", tc.file, rej, tc.want)
		}
		if rej != "" {
			continue
		}
		switch tc.file {
		case "bundle.dsse.json":
			if want := exampleBundle(t); !reflect.DeepEqual(want, res.Bundle) {
				t.Errorf("bundle differs from bundle.json:\nwant: %+v\ngot:  %+v", want, res.Bundle)
			}
			if res.Stage == nil || res.Stage.Index != 0 || res.Stage.Mode != "enforce" {
				t.Errorf("stage %+v, want stage 1 in enforce", res.Stage)
			}
		case "membership.dsse.json":
			if want := exampleMembership(t); !reflect.DeepEqual(want, res.Membership) {
				t.Errorf("membership differs from membership.json:\nwant: %+v\ngot:  %+v", want, res.Membership)
			}
		}
	}
}

// TestExampleStageSelection is acceptance criterion 4 (C.5.1 example): a payments member selects stage 1 with
// mode enforce, organisation policy v12 and the payments overlay; any other member the last stage with mode
// observe and organisation policy v11.
func TestExampleStageSelection(t *testing.T) {
	t.Parallel()
	b := exampleBundle(t)
	for _, tc := range []struct {
		name     string
		teams    []string
		index    int
		mode     string
		org      string
		overlays []string
	}{
		{"payments", []string{paymentsTeam}, 0, "enforce", "pv_01jd3s0a0a0a0a0a0a0a0a0a0c", []string{"pv_01jd3s0a0a0a0a0a0a0a0a0a0d"}},
		{"payments and docs", []string{docsTeam, paymentsTeam}, 0, "enforce", "pv_01jd3s0a0a0a0a0a0a0a0a0a0c", []string{"pv_01jd3s0a0a0a0a0a0a0a0a0a0d"}},
		{"no team", nil, 1, "observe", "pv_01jd2r0a0a0a0a0a0a0a0a0a0b", nil},
		{"docs", []string{docsTeam}, 1, "observe", "pv_01jd2r0a0a0a0a0a0a0a0a0a0b", []string{"pv_01jd3s0a0a0a0a0a0a0a0a0a0e"}},
		{"unknown team", []string{"team_01jd0a1b2c3d4e5f6g7h8j9kzz"}, 1, "observe", "pv_01jd2r0a0a0a0a0a0a0a0a0a0b", nil},
	} {
		sel, ok := Select(b, tc.teams)
		if !ok {
			t.Fatalf("%s: no stage", tc.name)
		}
		var overlays []string
		for _, d := range sel.Overlays {
			overlays = append(overlays, d.ID)
		}
		got := []any{sel.Index, sel.Mode, sel.OrgPolicy.ID, overlays}
		want := []any{tc.index, tc.mode, tc.org, tc.overlays}
		if !reflect.DeepEqual(want, got) {
			t.Errorf("%s:\nwant: %v\ngot:  %v", tc.name, want, got)
		}
	}
}
