// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestCICompatibility hashes the full rendered results (including fingerprints,
// locations and not-assessed records) of every SCN-60x fixture.
func TestCICompatibility(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	// The precision results (docs/release-notes/v0.1.0-precision.md) set
	// SCN-608 v2 to low confidence (60.0% baseline) and add a boolean-check TN.
	// Version 3 corrects fixture provenance; only rule_version changes in
	// the rendered results, with matching and confidence unchanged.
	// SCN-601 v2 and SCN-605 v2 add fixtures; the results of the earlier ones
	// change only in rule_version and the note of the trusted-trigger case.
	const want = "d8cac10dd183003aab83430ced62730c72dc4b9dbaf8224be5ed463257edd1d9"
	digest := sha256.New()
	count := 0
	for _, r := range set {
		if r.ID < "SCN-601" || r.ID > "SCN-609" {
			continue
		}
		for _, tc := range r.Tests {
			c, work := NewCase("../../../../rules", r, tc), t.TempDir()
			if _, err := Verify(t.Context(), set, c, work); err != nil {
				t.Fatal(err)
			}
			cfg, err := readCaseConfig(c.Dir)
			if err != nil {
				t.Fatal(err)
			}
			units, err := scanUnits(t.Context(), work, cfg)
			if err != nil {
				t.Fatal(err)
			}
			plans, err := selectPlans([]*rules.Rule{r}, cfg.Rules)
			if err != nil {
				t.Fatal(err)
			}
			findings, na, err := evaluate(t.Context(), plans, units)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range []any{r.ID, tc.Case, findings, na} {
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				digest.Write(data)
			}
			count++
		}
	}
	got := fmt.Sprintf("%x", digest.Sum(nil))
	t.Logf("%d fixtures; full result SHA-256 %s", count, got)
	if got != want {
		t.Fatalf("result bytes changed: got %s, want %s", got, want)
	}
}
