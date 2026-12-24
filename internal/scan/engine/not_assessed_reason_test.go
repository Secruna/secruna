// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

// TestNotAssessedReason: a rule's not_assessed reason outside the closed list
// of scan-engine §4.5 item 1 is mapped onto that list, never passed
// through, and the original reason is kept in detail.
func TestNotAssessedReason(t *testing.T) {
	for _, tc := range []struct {
		in, reason, detail string
	}{
		// Every reason of the closed list passes through unchanged.
		{"input_unparsed", "input_unparsed", ""},
		{"git_state_unknown", "git_state_unknown", ""},
		{"requires_flag", "requires_flag", ""},
		{"requires_permission", "requires_permission", ""},
		{"scope_not_scanned", "scope_not_scanned", ""},
		{"unsupported_in_mode", "unsupported_in_mode", ""},
		{"tree_truncated", "tree_truncated", ""},
		{"detector_error", "detector_error", ""},
		{"rule_limit_exceeded", "rule_limit_exceeded", ""},
		{"introspection_unavailable", "introspection_unavailable", ""},
		{"rule_skipped", "rule_skipped", ""},
		{"default_workflow_permissions_unknown", "requires_flag", "default_workflow_permissions_unknown"},
		{"permissions_unparsed", "input_unparsed", "permissions_unparsed"},
		{"local_action_unread", "input_unparsed", "local_action_unread"},
		{"triggers_unparsed", "input_unparsed", "triggers_unparsed"},
		{"composite_depth", "rule_limit_exceeded", "composite_depth"},
		{"expansion_limit", "rule_limit_exceeded", "expansion_limit"},
		{"runner_unknown", "rule_skipped", "runner_unknown"},
		{"a_reason_nobody_mapped", "detector_error", "a_reason_nobody_mapped"},
		{"", "detector_error", ""},
	} {
		reason, detail := notAssessedReason(tc.in)
		if reason != tc.reason || detail != tc.detail {
			t.Errorf("notAssessedReason(%q) = %q, %q; want %q, %q", tc.in, reason, detail, tc.reason, tc.detail)
		}
	}
}
