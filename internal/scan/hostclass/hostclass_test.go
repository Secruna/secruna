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
		{"ws://127.0.0.2:8080", Loopback},
		{"http://[::ffff:127.0.0.1]/mcp", Loopback},
		{"http://LOCALHOST./mcp", Loopback},
		{"http://172.31.0.1/mcp", Private},
		{"http://172.32.0.1/mcp", Public},
		{"http://169.254.169.254/", Private},
		{"http://[::ffff:169.254.169.254]/", Private},
		{"http://[fd00::1]/mcp", Private},
		{"http://mcp.internal/mcp", Private},
		{"http://localhost.example.com/mcp", Public},
		{"http://127.1/mcp", Unparsed},
		{"http://0x7f.0x1/mcp", Unparsed},
		{"http://a..example.com/mcp", Unparsed},
		{"http://${HOST}/mcp", Unparsed},
		{"http://$HOST/mcp", Unparsed},
		{"", Unparsed},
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
