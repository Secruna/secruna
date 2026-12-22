// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// summaryToken assembles a credential-shaped value from parts, so that the
// repository holds no contiguous credential-shaped literal.
func summaryToken() string { return j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") }

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestSummarise checks the four fields of the FR-1.8 summary
// (scan-engine §5.4 step 2, guard-classification §8.4).
func TestSummarise(t *testing.T) {
	t.Parallel()
	tok := summaryToken()
	accented := "pässwörd-éèê" // 12 code points, 17 bytes
	cases := []struct {
		name, pattern, value string
		want                 Summary
	}{
		{"prefix-bearing pattern", "github_token", tok, Summary{"github_token", "ghp_", 32, digest(tok)[:8]}},
		{"pattern without a public prefix", "password_pair", "hunter2-hunter2", Summary{"password_pair", "", 15, digest("hunter2-hunter2")[:8]}},
		{"length in code points", "password_pair", accented, Summary{"password_pair", "", 12, digest(accented)[:8]}},
		{"prefix counts code points", "jwt", "éèêë-rest", Summary{"jwt", "éèêë", 9, digest("éèêë-rest")[:8]}},
		{"value shorter than the prefix", "aws_access_key_id", "AK", Summary{"aws_access_key_id", "AK", 2, digest("AK")[:8]}},
		{"unknown pattern has no prefix", "no_such_pattern", tok, Summary{"no_such_pattern", "", 32, digest(tok)[:8]}},
		{"empty value", "password_pair", "", Summary{"password_pair", "", 0, digest("")[:8]}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := Summarise(c.pattern, c.value); got != c.want {
				t.Errorf("Summarise() = %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestSummaryNeverHoldsTheFullDigest proves that no form of a Summary carries
// more of the secret than its first four characters, nor more of the digest
// than its first eight (FR-1.8).
func TestSummaryNeverHoldsTheFullDigest(t *testing.T) {
	t.Parallel()
	tok := summaryToken()
	full := digest(tok)
	s := Summarise("github_token", tok)
	if s.SHA256Prefix != full[:8] {
		t.Fatalf("sha256_8 = %q, want %q", s.SHA256Prefix, full[:8])
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"pattern":"github_token","prefix4":"ghp_","length":32,"sha256_8":"` + full[:8] + `"}`; string(raw) != want {
		t.Errorf("JSON = %s, want %s", raw, want)
	}
	for _, out := range []string{string(raw), fmt.Sprintf("%v %+v %#v", s, s, s)} {
		// Beyond the first eight, no run of eight digest characters appears.
		for i := 1; i+8 <= len(full); i++ {
			if strings.Contains(out, full[i:i+8]) {
				t.Errorf("the output holds digest characters %d to %d: %s", i, i+8, out)
			}
		}
		if strings.Contains(out, tok[:5]) || strings.Contains(out, tok[4:10]) {
			t.Errorf("the output holds more than 4 characters of the value: %s", out)
		}
	}
	// A new field would be a new way out for the value: the test names all four.
	st := reflect.TypeFor[Summary]()
	names := make([]string, st.NumField())
	for i := range names {
		names[i] = st.Field(i).Name
	}
	if got, want := strings.Join(names, ","), "Pattern,Prefix4,Length,SHA256Prefix"; got != want {
		t.Errorf("Summary fields = %s, want %s", got, want)
	}
}

// TestSummarisePrefixBearingPatternsAreInTheTable ties the prefix-bearing list
// of guard-classification §8.4 to the pattern table.
func TestSummarisePrefixBearingPatternsAreInTheTable(t *testing.T) {
	t.Parallel()
	bearing := 0
	for _, p := range Patterns() {
		if Summarise(p.ID, "abcdefgh").Prefix4 != "" {
			bearing++
		}
	}
	if bearing != 12 {
		t.Errorf("%d patterns of the table show a prefix, want the 12 of guard-classification.md §8.4", bearing)
	}
}

// The explicit reconciliation in guard-classification §8.4 withholds
// value characters for these patterns, including in Scan JSON evidence.
func TestSummariseNonPublicPrefixes(t *testing.T) {
	t.Parallel()
	for _, pattern := range []string{"password_pair", "high_entropy", "bearer_literal", "basic_auth_url", "azure_client_secret"} {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()
			value := "{{secret:" + pattern + ":1}}"
			got := Summarise(pattern, value)
			want := Summary{Pattern: pattern, Length: len(value), SHA256Prefix: digest(value)[:8]}
			if got != want {
				t.Error("summary must omit a non-public prefix and retain only pattern, length and eight digest characters")
			}
		})
	}
}
