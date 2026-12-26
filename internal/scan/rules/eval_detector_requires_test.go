// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// TestEvaluateDetectorRequires: a detector rule whose scope, flag or input
// is missing is one not_assessed record and its detector is not run, as for
// a selector rule. The unit holds an affected client, so a detector that ran
// would report it. local_filesystem alone does not stop a detector rule: it
// reads followed files through the unit, also in organisation mode.
func TestEvaluateDetectorRequires(t *testing.T) {
	t.Parallel()
	inputs := []string{"git_index", "codeowners", "feed", "lock"}
	feedOnly := Facts{Inputs: []string{"feed"}}
	for _, tc := range []struct {
		name   string
		req    Requires
		facts  Facts
		reason string // "" when the detector runs
	}{
		{
			"met",
			Requires{Scopes: []string{"user"}, Flags: []string{"detect_versions"}, Inputs: []string{"feed"}},
			Facts{Scopes: []string{"repo", "user"}, Flags: []string{"detect_versions"}, Inputs: inputs},
			"",
		},
		{"scope", Requires{Scopes: []string{"user"}}, Facts{Scopes: []string{"repo"}, Inputs: inputs}, "scope_not_scanned"},
		{"flag", Requires{Flags: []string{"detect_versions"}}, Facts{Inputs: inputs}, "requires_flag"},
		{"flag before feed", Requires{Flags: []string{"detect_versions"}, Inputs: []string{"feed"}}, Facts{}, "requires_flag"},
		{"feed", Requires{Inputs: []string{"feed"}}, Facts{}, "rule_skipped"},
		{"lock", Requires{Inputs: []string{"feed", "lock"}}, feedOnly, "rule_skipped"},
		{"codeowners", Requires{Inputs: []string{"feed", "codeowners"}}, feedOnly, "rule_skipped"},
		{"git index", Requires{Inputs: []string{"feed", "git_index"}}, feedOnly, "git_state_unknown"},
		{"local file system", Requires{Inputs: []string{"feed", "local_filesystem"}}, feedOnly, ""},
		{"git index beside local file system", Requires{Inputs: []string{"feed", "local_filesystem", "git_index"}}, feedOnly, "git_state_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := rule(t, `{"detector":"client_version_advisory"}`)
			r.Confidence = "high"
			// The feed reaches a detector only when the rule names it.
			r.Requires = &tc.req
			u := Unit{
				ID:    "repo",
				Nodes: []model.Node{node("client", "id", "n", "version", "1.0.0", "config_paths", []any{".claude/settings.json"})},
				Feed: &Feed{ClientAdvisories: []ClientAdvisory{{
					Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: "1.0.1", SourceURL: "https://advisories.example.com/a",
				}}},
				Facts: tc.facts,
			}
			if tc.reason == "" {
				check(t, Evaluate(r, u), OutcomeMatch, []string{"n"}, nil)
				return
			}
			check(t, Evaluate(r, u), OutcomeNotAssessed, []string{}, []NotAssessed{{Reason: tc.reason}})
		})
	}
}
