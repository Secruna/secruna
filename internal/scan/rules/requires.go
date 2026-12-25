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
// available. scan-engine §4.4 names a reason for git_index and
// local_filesystem only. It names none for codeowners, feed and lock, and no
// reason of §4.5 fits them; rule_skipped, the general reason, is the choice
// of this implementation.
func inputReason(input string) string {
	switch input {
	case "git_index":
		return "git_state_unknown"
	case "local_filesystem":
		return "unsupported_in_mode"
	}
	return reasonUnsupported
}

// unmetDetector is unmet for a detector rule, except that a missing
// local_filesystem does not stop it: the detectors that name this input read
// followed files through the unit's model, which organisation mode fills from
// the repository tree, and report what they could not read themselves.
func (f Facts) unmetDetector(req *Requires) string {
	if req == nil {
		return ""
	}
	r := *req
	r.Inputs = slices.DeleteFunc(slices.Clone(r.Inputs), func(s string) bool { return s == "local_filesystem" })
	return f.unmet(&r)
}

// unmet returns the not_assessed reason of the requirements that the facts
// do not meet; "" when every requirement is met. Of several reasons the
// first of reasons() wins, as in records. A rule with an unmet requirement is
// not run (scan-engine §4.2). A required flag that is not set is
// requires_flag, github_settings included: Facts do not say whether a
// missing permission was the cause, so unmet never returns
// requires_permission.
func (f Facts) unmet(req *Requires) string {
	if req == nil {
		return ""
	}
	reason := ""
	add := func(r string) {
		if reason == "" || reasonRank(r) < reasonRank(reason) {
			reason = r
		}
	}
	for _, s := range req.Scopes {
		if !slices.Contains(f.Scopes, s) {
			add("scope_not_scanned")
		}
	}
	for _, s := range req.Flags {
		if !slices.Contains(f.Flags, s) {
			add("requires_flag")
		}
	}
	for _, s := range req.Inputs {
		if !slices.Contains(f.Inputs, s) {
			add(inputReason(s))
		}
	}
	return reason
}
