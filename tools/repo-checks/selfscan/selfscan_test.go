// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const header = "schema: secruna.scan-config/v1\n"

const allowedWalk = "walk:\n  exclude_paths:\n    - testdata/**\n    - rules/*.tests/**\n"

// TestCheck asserts that the self-scan configuration cannot be widened
// silently: every key that can hide a finding, an exclusion other than the
// two allowed ones and a suppression without an expiry are violations, and
// so are absent or unparsable files (fail closed).
func TestCheck(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		want []string
	}{
		{name: "the two allowed exclusions", data: header + allowedWalk},
		{name: "schema only", data: header},
		{
			name: "suppression with reason and expiry",
			data: header + allowedWalk + "suppress:\n  - rule: SCN-601\n    path: .github/workflows/review.yml\n" +
				"    reason: the base-only checkout is the design of SEC-127\n    expires: 2027-01-31\n",
		},
		{
			name: "exclude everything",
			data: header + "walk:\n  exclude_paths: [\"**\"]\n",
			want: []string{"walk.exclude_paths[0] is not one of testdata/**, rules/*.tests/**"},
		},
		{
			name: "a third exclusion",
			data: header + allowedWalk + "    - .github/**\n",
			want: []string{"walk.exclude_paths[2] is not one of testdata/**, rules/*.tests/**"},
		},
		{
			name: "suppression without expires",
			data: header + "suppress:\n  - rule: SCN-601\n    reason: the base-only checkout is the design\n",
			want: []string{"suppress[0] has no expires"},
		},
		{
			name: "suppression with an invalid expires",
			data: header + "suppress:\n  - rule: SCN-6*\n    reason: the base-only checkout is the design\n    expires: 2027-02-30\n",
			want: []string{"suppress[0].expires is not a valid YYYY-MM-DD date"},
		},
		{
			name: "suppression without reason",
			data: header + "suppress:\n  - rule: SCN-601\n    expires: 2027-01-31\n",
			want: []string{"suppress[0] has no reason"},
		},
		{
			name: "two bad suppressions are both reported",
			data: header + "suppress:\n  - rule: SCN-601\n  - rule: SCN-602\n    reason: a reason long enough\n",
			want: []string{"suppress[0] has no expires", "suppress[0] has no reason", "suppress[1] has no expires"},
		},
		{
			name: "rule exclusion widens the scan",
			data: header + "rules:\n  exclude: [SCN-6*]\n",
			want: []string{msgShape},
		},
		{
			name: "fail_on none widens the scan",
			data: header + "fail_on: none\n",
			want: []string{msgShape},
		},
		{
			name: "walk limit other than exclude_paths",
			data: header + "walk:\n  max_file_bytes: 1024\n",
			want: []string{msgShape},
		},
		{
			name: "unknown key in a suppression",
			data: header + "suppress:\n  - rule: SCN-601\n    reason: a reason long enough\n    expires: 2027-01-31\n    note: x\n",
			want: []string{msgShape},
		},
		{name: "wrong schema", data: "schema: secruna.scan-config/v2\n", want: []string{msgSchema}},
		{name: "empty file", data: "", want: []string{msgShape}},
		{name: "not YAML", data: "schema: [unclosed\n", want: []string{msgShape}},
		{name: "not a mapping", data: "- schema\n", want: []string{msgShape}},
		{name: "duplicate key", data: header + header, want: []string{msgShape}},
		{name: "second document", data: header + "---\n" + "fail_on: none\n", want: []string{msgShape}},
		{name: "too large", data: header + "#" + strings.Repeat("x", maxBytes) + "\n", want: []string{msgSize}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, Check([]byte(tc.data))); diff != "" {
				t.Errorf("Check (-want +got):\n%s", diff)
			}
		})
	}
}

// TestRepositoryConfig is the guard over the committed file: adding an
// exclusion outside the two allowed ones, a key that hides findings or a
// suppression without an expiry to .secruna/scan.yaml fails this test.
func TestRepositoryConfig(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".secruna", "scan.yaml"))
	if err != nil {
		t.Fatalf("read the repository scan configuration: %v", err)
	}

	if got := Check(data); len(got) > 0 {
		t.Errorf(".secruna/scan.yaml widens the self-scan:\n%s", strings.Join(got, "\n"))
	}
}
