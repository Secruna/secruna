// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

const header = "schema: secruna.scan-config/v1\n"

const allowedWalk = "walk:\n  exclude_paths:\n    - testdata/**\n    - rules/*.tests/**\n"

// today returns the injected date of every Check case.
func today() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }

// entry is one suppression that passes the guard on today, with path line p.
func entry(rule, p, expires string) string {
	return "  - rule: " + rule + "\n" + p + "    reason: the base-only checkout is the design\n    expires: " + expires + "\n"
}

const reviewPath = "    path: .github/workflows/review.yml\n"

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
			data: header + "suppress:\n  - rule: SCN-601\n" + reviewPath + "    reason: the base-only checkout is the design\n",
			want: []string{"suppress[0] has no expires"},
		},
		{
			name: "suppression with an invalid expires",
			data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2027-02-30"),
			want: []string{"suppress[0].expires is not a valid YYYY-MM-DD date"},
		},
		{
			name: "suppression without reason",
			data: header + "suppress:\n  - rule: SCN-601\n" + reviewPath + "    expires: 2027-01-31\n",
			want: []string{"suppress[0] has no reason"},
		},
		{
			name: "two bad suppressions are both reported",
			data: header + "suppress:\n  - rule: SCN-601\n" + reviewPath + "  - rule: SCN-602\n" + reviewPath + "    reason: a reason long enough\n",
			want: []string{"suppress[0] has no expires", "suppress[0] has no reason", "suppress[1] has no expires"},
		},
		{
			name: "suppression by fingerprint",
			data: header + "suppress:\n" + entry("SCN-601", "    fingerprint: sha256:0011\n", "2027-01-31"),
		},
		{name: "expires today", data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2026-12-03")},
		{name: "expires on the last allowed day", data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2027-03-03")},
		{
			name: "expires one day after the horizon",
			data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2027-03-04"),
			want: []string{"suppress[0].expires is more than 90 days after today"},
		},
		{
			name: "expires in 9999",
			data: header + "suppress:\n" + entry("SCN-601", reviewPath, "9999-12-31"),
			want: []string{"suppress[0].expires is more than 90 days after today"},
		},
		{
			name: "expired yesterday",
			data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2026-12-02"),
			want: []string{"suppress[0].expires has passed"},
		},
		{
			name: "rule glob",
			data: header + "suppress:\n" + entry("SCN-6*", reviewPath, "2027-01-31"),
			want: []string{"suppress[0].rule is not one exact rule id"},
		},
		{
			name: "rule alternatives",
			data: header + "suppress:\n" + entry("SCN-60{1,2}", reviewPath, "2027-01-31"),
			want: []string{"suppress[0].rule is not one exact rule id"},
		},
		{
			name: "no rule",
			data: header + "suppress:\n  - path: .github/workflows/review.yml\n    reason: a reason long enough\n    expires: 2027-01-31\n",
			want: []string{"suppress[0].rule is not one exact rule id"},
		},
		{
			name: "neither path nor fingerprint",
			data: header + "suppress:\n" + entry("SCN-601", "", "2027-01-31"),
			want: []string{"suppress[0] has neither path nor fingerprint"},
		},
		{
			name: "path glob",
			data: header + "suppress:\n" + entry("SCN-601", "    path: .github/**\n", "2027-01-31"),
			want: []string{"suppress[0].path is not one exact path"},
		},
		{
			name: "flow-style suppression is checked alike",
			data: "{schema: secruna.scan-config/v1, suppress: [{rule: SCN-6*, reason: a reason long enough, expires: 9999-01-01}]}\n",
			want: []string{
				"suppress[0].rule is not one exact rule id", "suppress[0] has neither path nor fingerprint",
				"suppress[0].expires is more than 90 days after today",
			},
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

			if diff := cmp.Diff(tc.want, Check([]byte(tc.data), today())); diff != "" {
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

	// The expiry is checked against the current UTC date on purpose: an
	// expired or over-long suppression must fail the guard on the day it
	// becomes one, without a change to the file.
	if got := Check(data, time.Now().UTC()); len(got) > 0 {
		t.Errorf(".secruna/scan.yaml widens the self-scan:\n%s", strings.Join(got, "\n"))
	}
}

// TestHasSuppression: the label decision comes from the parsed file, so that
// flow style, quoted keys and aliases cannot hide a suppression, and a file
// that does not parse counts as holding one (fail closed).
func TestHasSuppression(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		want bool
	}{
		{name: "schema only", data: header},
		{name: "exclusions only", data: header + allowedWalk},
		{name: "empty list", data: header + "suppress: []\n"},
		{name: "null", data: header + "suppress:\n"},
		{name: "block style", data: header + "suppress:\n" + entry("SCN-601", reviewPath, "2027-01-31"), want: true},
		{name: "flow style", data: "{schema: secruna.scan-config/v1, suppress: [{rule: SCN-601}]}\n", want: true},
		{name: "quoted key", data: header + "\"suppress\": [{rule: SCN-601}]\n", want: true},
		{name: "indented flow mapping", data: "{\n  schema: secruna.scan-config/v1,\n  suppress: [{rule: SCN-601}]\n}\n", want: true},
		{name: "alias", data: "x: &s [{rule: SCN-601}]\nschema: secruna.scan-config/v1\nsuppress: *s\n", want: true},
		{name: "merge key", data: "base: &b {suppress: [{rule: SCN-601}]}\n<<: *b\nschema: secruna.scan-config/v1\n", want: true},
		{name: "second document", data: header + "---\nsuppress: [{rule: SCN-601}]\n", want: true},
		{name: "not YAML", data: "suppress: [unclosed\n", want: true},
		{name: "not a mapping", data: "- suppress\n", want: true},
		{name: "empty file", data: "", want: true},
		{name: "too large", data: header + "#" + strings.Repeat("x", maxBytes) + "\n", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := HasSuppression([]byte(tc.data)); got != tc.want {
				t.Errorf("HasSuppression = %v, want %v", got, tc.want)
			}
		})
	}
}
