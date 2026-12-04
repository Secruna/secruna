// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Examples contain illustrative signatures and codes, so these golden checks
// cover wire shapes; proof verification is exercised by the exchange tests.
func TestLoginGoldenWireExamples(t *testing.T) {
	for _, tc := range []struct {
		name string
		body any
	}{
		{"start.request", new(loginStart)},
		{"start.response", new(Challenge)},
		{"poll.request", new(loginPoll)},
		{"poll.response", new(loginResultBody)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile("../../docs/examples/guard/device-api/device-auth-" + tc.name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if err = loginDecode(raw, tc.body); err != nil {
				t.Fatal(err)
			}
			roundtrip, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatal(err)
			}
			var want, got any
			if err = json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(roundtrip, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("wire fields differ from the documented example")
			}
		})
	}
}
