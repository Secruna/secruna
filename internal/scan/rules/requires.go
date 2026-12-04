// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import "slices"

// Facts are what a run provides to the requires block of a rule in one unit
// (scan-engine §4.2, §4.4): the scopes scanned (repo, user), the flags
// set (detect_versions, mcp_introspect, allow_exec, github_settings) and the
// inputs available (git_index, codeowners, feed, lock, local_filesystem).
// Anything not listed is not available, so zero Facts meet no requirement.
type Facts struct {
	Scopes []string
	Flags  []string
	Inputs []string
}

// inputReason is the not_assessed reason of a required input that is not
// available (scan-engine §4.4). codeowners, feed and lock have no reason
// of their own in §4.5; they are rule_skipped.
func inputReason(input string) string {
	switch input {
	case "git_index":
		return "git_state_unknown"
	case "local_filesystem":
		return "unsupported_in_mode"
	}
	return reasonUnsupported
}

// unmet returns the not_assessed reason of the first requirement that the
// facts do not meet, scopes first, then flags, then inputs, each in file
// order; "" when every requirement is met. A rule with an unmet requirement
// is not run (scan-engine §4.2).
func (f Facts) unmet(req *Requires) string {
	if req == nil {
		return ""
	}
	for _, s := range req.Scopes {
		if !slices.Contains(f.Scopes, s) {
			return "scope_not_scanned"
		}
	}
	for _, s := range req.Flags {
		if !slices.Contains(f.Flags, s) {
			return "requires_flag"
		}
	}
	for _, s := range req.Inputs {
		if !slices.Contains(f.Inputs, s) {
			return inputReason(s)
		}
	}
	return ""
}
