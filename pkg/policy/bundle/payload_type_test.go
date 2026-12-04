// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"reflect"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
)

func TestVerifyExpectedPayloadType(t *testing.T) {
	t.Parallel()
	bundleEnvelope := signedBundle(t, exampleBundle(t))
	membershipEnvelope := seal(t, kidPinned, MembershipPayloadType, mustCanon(t, exampleMembership(t)))
	keySetEnvelope := seal(t, kidPinned, sign.KeySetPayloadType, keySetDoc(t, kidPinned))
	pinned := pinnedKeySet(t)
	for _, tc := range []struct {
		name         string
		envelope     []byte
		expectedType string
		pinned       *sign.KeySet
		want         Rejection
	}{
		{"bundle requested", bundleEnvelope, BundlePayloadType, pinned, ""},
		{"membership requested", membershipEnvelope, MembershipPayloadType, pinned, ""},
		{"membership returned for bundle", membershipEnvelope, BundlePayloadType, pinned, SchemaInvalid},
		{"bundle returned for membership", bundleEnvelope, MembershipPayloadType, pinned, SchemaInvalid},
		{"membership mismatch before signature check", membershipEnvelope, BundlePayloadType, nil, SchemaInvalid},
		{"bundle mismatch before signature check", bundleEnvelope, MembershipPayloadType, nil, SchemaInvalid},
		{"absent expected type", bundleEnvelope, "", pinned, SchemaInvalid},
		{"unknown expected type", membershipEnvelope, "application/vnd.secruna.unknown.v1+json", pinned, SchemaInvalid},
		{"unsupported expected type", keySetEnvelope, sign.KeySetPayloadType, pinned, SchemaInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, rej := Verify(tc.envelope, tc.expectedType, tc.pinned, nil, paymentsDevice(), mustTime(t, vectorNow))
			if rej != tc.want {
				t.Fatalf("rejection %q, want %q for expected type %q", rej, tc.want, tc.expectedType)
			}
			if rej != "" {
				if !reflect.DeepEqual(res, Result{}) {
					t.Error("rejected envelope returned a nonempty result")
				}
				return
			}
			if res.PayloadType != tc.expectedType ||
				(res.Bundle != nil) != (tc.expectedType == BundlePayloadType) ||
				(res.Membership != nil) != (tc.expectedType == MembershipPayloadType) {
				t.Error("accepted result does not match the requested document type")
			}
		})
	}
}
