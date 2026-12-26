// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import "slices"

// Platform-neutral node kinds implement ADR 0028 level 3 point 2.
const (
	KindCIPipeline = "ci_pipeline"
	KindCIJob      = "ci_job"
	KindCIStep     = "ci_step"
)

// CI trigger trust classes describe possible contributors, not token privileges.
// Fork means fork-origin code can run; untrusted_contributor means outsiders can
// supply event content. A reusable or unrecognised event has Unknown trust.
const (
	CITrusted              = "trusted"
	CIUntrustedContributor = "untrusted_contributor"
	CIFork                 = "fork"
)

// CI reference pin classes describe the declared reference, not its immutability.
// In particular, exact_version tags may move. Unknown is distinct from none.
const (
	CIPinDigest       = "digest"
	CIPinCommit       = "commit"
	CIPinExactVersion = "exact_version"
	CIPinRange        = "range"
	CIPinNone         = "none"
)

// CITrigger records a named event with independently classified trust. Unknown
// or absent trust is preserved as Unknown rather than upgraded to trusted.
func CITrigger(name, trust string, loc Loc) Value {
	v := NewUnknown("ci_trigger_trust_unknown", loc)
	if slices.Contains([]string{CITrusted, CIUntrustedContributor, CIFork}, trust) {
		v = NewString(trust, "", loc)
	}
	return NewMap([]Member{{Key: "name", Value: NewString(name, "", loc)}, {Key: "trust", Value: v}}, loc)
}

// CIReference records an unresolved include, template, component, orb, pipe,
// action, image or service image. Targets pass through Value's secret redaction.
// No resolution or I/O is performed, even for an immutable pin.
func CIReference(kind string, target Value, pin string) Value {
	loc := target.Loc()
	p := NewUnknown("ci_pin_unknown", loc)
	if slices.Contains([]string{CIPinDigest, CIPinCommit, CIPinExactVersion, CIPinRange, CIPinNone}, pin) {
		p = NewString(pin, "", loc)
	}
	return NewMap([]Member{
		{Key: "kind", Value: NewString(kind, "", loc)},
		{Key: "target", Value: target},
		{Key: "pin", Value: p},
		{Key: "resolved", Value: NewBool(false, loc)},
	}, loc)
}

// CINode copies source fields and identity without mutation; added fields override.
// All kinds carry platform, position and CITrigger values (or Unknown). Jobs carry
// reachable_secrets (static names, * for dynamic/inherited), reachable_variables
// (env values/vars names), token_scope, image, external_references and agent_steps.
// These are local facts, not a runtime inventory; unresolved agents remain Unknown.
// Names used only by a remote workflow, or only configured on the platform, are not
// listed. For GitHub Actions, token_scope is the configured scope: it is not lowered
// for a fork event, and an unconfigured repository default stays Unknown.
func CINode(source Node, kind string, loc Loc, fields ...Member) Node {
	source.Kind = kind
	position := NewMap([]Member{
		{Key: "line", Value: NewInt(int64(loc.Line), loc)},
		{Key: "column", Value: NewInt(int64(loc.Col), loc)},
	}, loc)
	members := append(slices.Clone(source.Fields), Member{Key: "position", Value: position})
	source.Fields = NewMap(append(members, fields...), loc).Members()
	return source
}
