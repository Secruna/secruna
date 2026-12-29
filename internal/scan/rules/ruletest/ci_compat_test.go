// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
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
	// SCN-601 gives id_token_write null, not false, for Unknown permissions
	// (tp-3-unknown, tp-6-widened); no other byte changes.
	// SCN-601 v2 adds the combination with SCN-602 and its fixture, and SCN-605
	// v2 adds fixtures; the results of the earlier ones change only in
	// rule_version and the note of the trusted-trigger case.
	// SCN-608 v4 leaves out the model credential of an agent command line and
	// adds its fixture; the other fixtures change in rule_version only.
	// SCN-603 v2 changes the note of the issue-labelling case and SCN-605 v3 the
	// fingerprint; the severities and the number of findings do not change.
	// SCN-601 v3 changes the results of these fixtures in rule_version only, and
	// so does SCN-602 v2. SCN-609 v2 adds the step index and the id to its
	// evidence, the id to its fingerprint, and five fixtures, which are in the
	// second hash: job and step variables, expressions, unreadable triggers.
	// SCN-602 v3 changes the results of these fixtures in rule_version only.
	const want = "44656acc5ad733999baa274e10a0a0c35b94f1f178f88f4f61d37dbc0f9cfeb2"
	// Cases added since have their own hash, so that the one above still shows
	// that the results of the earlier fixtures did not change. SCN-608 v4 changes
	// them in rule_version only.
	const wantAdded = "ac192b8715e496517b083e090cfe6fee2c196da3a807ff9c59340d208b3e574e"
	added := []string{"SCN-602/tp-6-composite-checkout", "SCN-603/tp-4-credential", "SCN-603/tp-5-unreadable-trigger", "SCN-605/tn-4-prompt", "SCN-605/tp-8-arguments", "SCN-608/tp-6-multi-job", "SCN-608/tp-7-composite", "SCN-608/tp-8-gh-aw", "SCN-608/tp-9-malformed", "SCN-609/tn-4-debug-elsewhere", "SCN-609/tp-5-step-debug-comment", "SCN-609/tp-6-debug-scopes", "SCN-609/tp-7-expression", "SCN-609/tp-8-unknown-trigger"}
	digest, addedDigest := sha256.New(), sha256.New()
	count, addedCount := 0, 0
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
			sum := digest
			if slices.Contains(added, r.ID+"/"+tc.Case) {
				sum = addedDigest
				addedCount++
			}
			for _, value := range []any{r.ID, tc.Case, findings, na} {
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				sum.Write(data)
			}
			count++
		}
	}
	got := fmt.Sprintf("%x", digest.Sum(nil))
	t.Logf("%d fixtures; full result SHA-256 %s", count, got)
	if got != want {
		t.Errorf("result bytes changed: got %s, want %s", got, want)
	}
	if addedCount != len(added) {
		t.Errorf("%d added fixtures found, want %d", addedCount, len(added))
	}
	if got := fmt.Sprintf("%x", addedDigest.Sum(nil)); got != wantAdded {
		t.Errorf("result bytes of the added fixtures changed: got %s, want %s", got, wantAdded)
	}
}
