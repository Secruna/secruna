// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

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
		{"git_index_unavailable", "git_state_unknown", "git_index_unavailable"},
		{"not_in_repository", "git_state_unknown", "not_in_repository"},
		{"non_integer_number", "input_unparsed", "non_integer_number"},
		{"ci_image_unparsed", "input_unparsed", "ci_image_unparsed"},
		{"ci_task_version_unparsed", "input_unparsed", "ci_task_version_unparsed"},
		{"input_too_deep", "rule_limit_exceeded", "input_too_deep"},
		{"value_truncated", "rule_limit_exceeded", "value_truncated"},
		{"codeowners_unavailable", "rule_skipped", "codeowners_unavailable"},
		{"script_path_unresolved", "rule_skipped", "script_path_unresolved"},
		{"ci_external_unresolved", "rule_skipped", "ci_external_unresolved"},
		{"a_reason_nobody_mapped", "detector_error", "a_reason_nobody_mapped"},
		{"", "detector_error", ""},
	} {
		reason, detail := notAssessedReason(tc.in)
		if reason != tc.reason || detail != tc.detail {
			t.Errorf("notAssessedReason(%q) = %q, %q; want %q, %q", tc.in, reason, detail, tc.reason, tc.detail)
		}
	}
}

// TestEveryModelReasonIsMapped reads from their source the reasons that the
// parsers and the model give an Unknown value. A reason that
// notAssessedReason does not name would be reported as a failed detector.
func TestEveryModelReasonIsMapped(t *testing.T) {
	source := regexp.MustCompile(`(?:\breason[A-Z]\w*\s*=\s*|NewUnknown\()"([a-z_]+)"`)
	for dir, known := range map[string]string{"../parse": "git_index_unavailable", "../model": "ci_pin_unknown"} {
		var found []string
		err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			data, err := fs.ReadFile(os.DirFS(dir), p)
			if err != nil {
				return err
			}
			for _, m := range source.FindAllStringSubmatch(string(data), -1) {
				found = append(found, m[1])
				if reason, _ := notAssessedReason(m[1]); reason == "detector_error" {
					t.Errorf("%s/%s: the reason %q is not mapped", dir, p, m[1])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(found, known) { // the search itself works
			t.Errorf("%s: reasons read from the source %v lack %q", dir, found, known)
		}
	}
}
