// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/config"
	"github.com/secruna/secruna/internal/scan/model"
)

// TestAllowListValuesUnappliedList: accept_tag_pinning_for is not applied, so
// a configuration that sets it gives an unknown list, never an empty one that
// a rule could take for "nobody is accepted".
func TestAllowListValuesUnappliedList(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		owners []string
		want   model.Kind
	}{
		{"not set", nil, model.KindList},
		{"set", []string{"acme"}, model.KindUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, _ := allowListValues(&config.Config{AcceptTagPinningFor: tc.owners}).Get("accept_tag_pinning_for")
			if got.Kind() != tc.want {
				t.Errorf("kind = %v, want %v", got.Kind(), tc.want)
			}
		})
	}
}
