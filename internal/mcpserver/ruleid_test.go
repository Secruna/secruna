// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"regexp"
	"testing"
)

// isRuleID is the written-out form of the expression of scan-engine §10.3 (explain_rule). It accepts and
// refuses exactly what the expression does, on the bounds of each part and on input that is not a rule id.
func TestIsRuleIDMatchesTheRuleIDExpression(t *testing.T) {
	t.Parallel()

	form := regexp.MustCompile(`^[A-Z][A-Z0-9]{1,9}-[0-9]{3,5}$`)

	accepted := 0

	for _, id := range []string{
		"SCN-101", "SCN-12345", "AB-123", "A1-123", "A123456789-123", "ABCDEFGHIJ-99999",
		"", "-", "SCN", "SCN-", "-101", "S-101", "SCN-12", "SCN-123456", "ABCDEFGHIJK-123", "1CN-101", "sCN-101",
		"SCn-101", "SCN_101", "SCN-1a1", "SCN-101\n", "\nSCN-101", " SCN-101", "SCN-101 ", "SCN--101", "SCN-10-1",
		"SC-N-101", "SCN-101-", "SCN-١٢٣", "ŚCN-101", "SCN-101\x00", "SCN\x00-101", "SCN-+101", "SCN-1.1",
	} {
		want := form.MatchString(id)
		if want {
			accepted++
		}

		if got := isRuleID(id); got != want {
			t.Errorf("isRuleID(%q) = %t, the expression gives %t", id, got, want)
		}
	}

	if accepted != 6 {
		t.Errorf("the expression accepts %d of the ids, want 6, so both outcomes are tested", accepted)
	}
}
