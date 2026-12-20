// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

func TestLoggingFacts(t *testing.T) {
	for _, tc := range []struct{ field, yaml, want string }{
		{"commands_restricted", "target: {commands: restricted}", "true"},
		{"commands_restricted", "target: {commands: any}", "false"},
		{"commands_restricted", "target: host", "false"},
		{"commands_restricted", "target: {commands: '${{ parameters.mode }}'}", "<unknown:input_unparsed>"},
		{"commands_restricted", "target: []", "<unknown:input_unparsed>"},
		{"persist_credentials", "persistCredentials: true", "true"},
		{"persist_credentials", "persistCredentials: false", "false"},
		{"persist_credentials", "persistCredentials: $(persist)", "<unknown:input_unparsed>"},
	} {
		t.Run(tc.yaml, func(t *testing.T) {
			p := run("steps:\n- checkout: self\n  "+tc.yaml+"\n", nil)
			n := first(t, p, model.KindCIStep)
			if got := at(n, tc.field); got != tc.want {
				t.Fatalf("%s = %s, want %s", tc.field, got, tc.want)
			}
		})
	}
}
