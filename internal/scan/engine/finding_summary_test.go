// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/secrets"
)

// TestFindingEvidenceOmitsNonPublicPrefixes exercises detection, the model
// probe and finding construction for patterns whose prefixes are not public.
// guard-classification §8.4 explicitly reconciles FR-1.8 for these patterns.
func TestFindingEvidenceOmitsNonPublicPrefixes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern, key, before, span, after string
	}{
		{pattern: "password_pair", key: "PASSWORD", span: strings.Repeat("Hu7", 4)},
		{pattern: "high_entropy", key: "SIGNING_KEY", span: strings.Join([]string{"Zx9Qw3ErTy7Ui1Op", "5As2Df8Gh4Jk6Lz0X"}, "")},
		{pattern: "bearer_literal", key: "AUTHORIZATION", before: "Bearer ", span: strings.Join([]string{"Zq7mWp2xLk9v", "Rt5sYu3oNb1c"}, "")},
		{pattern: "basic_auth_url", key: "REMOTE_URL", before: "https://Alice:", span: strings.Join([]string{"Zq7mWp", "2xLk9v"}, ""), after: "@example.com/acme"},
		{pattern: "azure_client_secret", key: "CLIENT_SETTING", span: strings.Join([]string{"Ab1", "8Q~", "xY9.zW_8vU-7tS~6rQ5pO4nM3lK2jI1h"}, "")},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			t.Parallel()
			r := scn501Rule(t)
			doc := []member{{"mcpServers", []member{{"acme", []member{
				{"command", "acme"},
				{"env", []member{{tc.key, tc.before + tc.span + tc.after}}},
			}}}}}
			got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(doc, "  ", "\n")))
			if err != nil || len(got) != 1 {
				t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
			}
			want := secrets.Summary{Pattern: tc.pattern, Length: len(tc.span), SHA256Prefix: sha256Hex(tc.span)[:8]}
			if diff := cmp.Diff(want, got[0].Evidence["secret"]); diff != "" {
				t.Error("evidence differs from the expected summary")
			}
			out, err := json.Marshal(got[0])
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), tc.span[:4]) || strings.Contains(string(out), sha256Hex(tc.span)) {
				t.Error("finding contains a non-public prefix or full digest")
			}
		})
	}
}
