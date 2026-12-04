// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import "testing"

// TestIsExceptionID pins the id form that replaced the package-level regexp
// ^exc-[0-9a-f]{8}$ (guard-runtime §2.1 rule 3: no init work).
func TestIsExceptionID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		id   string
		want bool
	}{
		{"exc-0123abcd", true},
		{"exc-ffffffff", true},
		{"exc-0123ABCD", false},
		{"exc-0123abc", false},
		{"exc-0123abcde", false},
		{"exc-0123abcg", false},
		{"xexc-0123abcd", false},
		{"", false},
		{"exc-", false},
		{"exc-0123abc\n", false},
		{"exc-0123abcé", false},
	}

	for _, c := range cases {
		if got := isExceptionID(c.id); got != c.want {
			t.Errorf("isExceptionID(%q) = %v, want %v", c.id, got, c.want)
		}
	}
}
