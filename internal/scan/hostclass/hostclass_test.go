// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hostclass

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"http://localhost:3000/mcp", Loopback},
		{"http://[::1]:3000/mcp", Loopback},
		{"http://10.0.0.5/mcp", Private},
		{"http://printer.local/mcp", Private},
		{"http://printer/mcp", SingleLabel},
		{"http://mcp.example.com", Public},
		{"http://exa mple.com", Unparsed},
		{"http://", Unparsed},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			if got := Classify(tc.input); got != tc.want {
				t.Errorf("Classify(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}
