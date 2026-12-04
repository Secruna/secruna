// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

func TestVerifyProductRepository(t *testing.T) {
	t.Parallel()
	_, r := builtinSet(t)
	for _, tc := range []struct {
		name, kind, want string
	}{
		{"ok-tp-untracked", KindTruePositive, ""},
		{"ok-tp-tracked", KindTruePositive, ""},
		{"ok-tn", KindTrueNegative, ""},
		// Negative controls use deliberately wrong goldens and malformed input.
		{"bad-severity", KindTruePositive, "severity"},
		{"bad-count", KindTruePositive, "findings, want"},
		{"bad-expected-empty", KindTruePositive, "true_positive case has no finding"},
		{"bad-tn-finding", KindTrueNegative, "true_negative case has"},
		{"bad-unparsed", KindTrueNegative, "not assessed"},
		{"bad-vacuous", KindTrueNegative, "tested nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := NewCase("testdata", r, rules.Test{Case: tc.name, Kind: tc.kind})
			work := t.TempDir()
			values, err := materialise(c.Dir, c.Seed, work, caseConfig{})
			if err != nil {
				t.Fatal(err)
			}
			err = VerifyProductRepository(t.Context(), c, work, values)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// Unsupported cases must be refused before the engine could read host roots.
func TestVerifyProductRepositoryRefusesOverrides(t *testing.T) {
	t.Parallel()
	_, r := builtinSet(t)
	for _, cfg := range []string{
		"scope: user", "scope: all", "os: linux", "env: {CI: 'true'}",
		"container: true", "rules: [SCN-502]", "trusted_hosts: [example.com]",
		"trusted_marketplaces: [example.com]",
	} {
		t.Run(cfg, func(t *testing.T) {
			t.Parallel()
			c := Case{Rule: r, Dir: t.TempDir()}
			if err := writeFile(c.Dir+"/case.yaml", []byte(cfg)); err != nil {
				t.Fatal(err)
			}
			if err := VerifyProductRepository(t.Context(), c, "", nil); !errors.Is(err, ErrProductCaseUnsupported) {
				t.Fatalf("error = %v, want unsupported case", err)
			}
		})
	}
	if err := VerifyProductRepository(t.Context(), Case{}, "", nil); !errors.Is(err, errNoRule) {
		t.Fatalf("missing rule: %v", err)
	}
	c := Case{Rule: &rules.Rule{ID: "SCN-101"}}
	if err := VerifyProductRepository(t.Context(), c, "", nil); !errors.Is(err, ErrProductCaseUnsupported) {
		t.Fatalf("unsupported rule: %v", err)
	}
}
