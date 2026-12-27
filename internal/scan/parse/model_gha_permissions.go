// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"slices"

	"github.com/secruna/secruna/internal/scan/model"
)

// Unknown reasons of the job permissions.
const (
	reasonDefaultPermissions = "default_workflow_permissions_unknown"
	reasonPermissionValue    = "permissions_unparsed"
)

// The permission shorthands and levels of github-actions notes §1.
const (
	permReadAll  = "read-all"
	permWriteAll = "write-all"
	permRead     = "read"
	permWrite    = "write"
	permNone     = "none"
)

// permissionScopes are the GITHUB_TOKEN permission keys of
// github-actions notes §1.
var permissionScopes = []string{ //nolint:gochecknoglobals // immutable data list
	"actions", "artifact-metadata", "attestations", "checks", "code-quality", "contents", "copilot-requests",
	"deployments", "discussions", "id-token", "issues", "packages", "pages", "pull-requests", "security-events",
	"statuses", "vulnerability-alerts",
}

// writeScopes are the scopes whose write level makes HAS_WRITE true
// (scan-engine §4.10 definition 3).
var writeScopes = []string{ //nolint:gochecknoglobals // immutable data list
	"contents", "pull-requests", "issues", "actions", "discussions", "packages", "deployments", "statuses", "checks",
	"id-token",
}

// declaredPermissions normalises a declared permissions value: the string
// read-all or write-all, or a map of scope to level ({} included). Any other
// value is Unknown.
func declaredPermissions(v *YAMLValue) model.Value {
	l := model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
	switch {
	case v.Kind == YAMLString && (v.Text == permReadAll || v.Text == permWriteAll):
		return model.NewString(v.Text, "", l)
	case v.Kind == YAMLMap:
		return yamlValue(v, "")
	}
	return model.NewUnknown(reasonPermissionValue, l)
}

// effectivePermissions expands a declared value (definition 3): read-all and
// write-all give every scope read or write, a map gives its scopes and none
// for the others. A level other than read, write or none is Unknown for its
// scope; an Unknown declaration is Unknown. A level that is not written for
// its scope is located at the declaration, so that a finding on it has a line.
// The read-only token of a pull request from a fork is not applied: the same
// job also runs for branches of the repository, with the permissions returned
// here.
func effectivePermissions(declared model.Value) model.Value {
	all := func(level string) []model.Member {
		out := make([]model.Member, len(permissionScopes))
		for i, s := range permissionScopes {
			out[i] = model.Member{Key: s, Value: model.NewString(level, "", declared.Loc())}
		}
		return out
	}
	if s, ok := declared.Str(); ok && declared.Kind() == model.KindString {
		switch s {
		case permReadAll:
			return model.NewMap(all(permRead), declared.Loc())
		case permWriteAll:
			return model.NewMap(all(permWrite), declared.Loc())
		}
	}
	if declared.Kind() != model.KindMap {
		return model.NewUnknown(reasonPermissionValue, declared.Loc())
	}
	members := all(permNone)
	for _, m := range declared.Members() {
		level, ok := m.Value.Str()
		if !ok || m.Value.Kind() != model.KindString || !slices.Contains([]string{permRead, permWrite, permNone}, level) {
			members = append(members, model.Member{Key: m.Key, Value: model.NewUnknown(reasonPermissionValue, m.Value.Loc())})
			continue
		}
		members = append(members, model.Member{Key: m.Key, Value: m.Value})
	}
	return model.NewMap(members, declared.Loc())
}

// defaultPermissions is the repository default of the scan configuration:
// read and write act as read-all and write-all; anything else, including
// not configured, is Unknown.
func defaultPermissions(gha GHAConfig) model.Value {
	switch gha.DefaultWorkflowPermissions {
	case permRead:
		return effectivePermissions(str(permReadAll))
	case permWrite:
		return effectivePermissions(str(permWriteAll))
	}
	return model.NewUnknown(reasonDefaultPermissions, model.Loc{})
}

// hasWrite is true when a scope of writeScopes is write, Unknown when the
// permissions or one of those scopes is Unknown (possibly write), else false.
func hasWrite(eff model.Value) model.Value {
	if eff.IsUnknown() {
		return model.NewUnknown(eff.UnknownReason(), eff.Loc())
	}
	unknown := false
	for _, s := range writeScopes {
		v, st := eff.Get(s)
		if level, _ := v.Str(); st == model.StatusFound && level == permWrite {
			return model.NewBool(true, model.Loc{})
		}
		unknown = unknown || st == model.StatusUnknown
	}
	if unknown {
		return model.NewUnknown(reasonPermissionValue, model.Loc{})
	}
	return model.NewBool(false, model.Loc{})
}
