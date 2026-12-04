// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestDetectorAnchorIgnoresHome: the fingerprint of a detector finding located
// at (or related to) a project key of ~/.claude.json, whose keys are absolute
// paths, does not depend on the home directory of the machine (§5.5): the home
// prefix is anchored as ~, as locate does for declarative hits.
func TestDetectorAnchorIgnoresHome(t *testing.T) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == "SCN-507" })
	if i < 0 {
		t.Fatal("SCN-507 is not in the catalogue")
	}
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	at := func(home string) rules.Location {
		project := strings.ReplaceAll(home+"/work/acme", "/", "~1")
		return rules.Location{Path: "~/.claude.json", Line: 12, Pointer: "/projects/" + project + "/mcpServers/github"}
	}
	build := func(home string) Finding {
		t.Helper()
		node := model.Node{Kind: "mcp_server", Unit: "local/acme", Client: "claude-code", File: "~/.claude.json", Scope: model.ScopeLocal}
		hit := rules.Hit{Node: node, Detector: &rules.DetectHit{
			Location: at(home), Related: []rules.Location{at(home)},
			Evidence: map[string]model.Value{
				"client": str("claude-code"), "name": str("github"), "winning_scope": str("local"),
				"project_over_user": model.NewBool(false, model.Loc{}), "definitions": model.NewList(nil, model.Loc{}),
			},
		}}
		fs, err := Build(all[i], []Raw{{Hit: hit, Origin: Origin{Home: home}}})
		if err != nil || len(fs) != 1 {
			t.Fatalf("Build(home %s) = %d findings, %v", home, len(fs), err)
		}
		return fs[0]
	}
	alice, bob := build("/home/alice"), build("/home/bob")
	if alice.Fingerprint != bob.Fingerprint || alice.ID != bob.ID {
		t.Errorf("fingerprint depends on home: %s / %s, id %s / %s", alice.Fingerprint, bob.Fingerprint, alice.ID, bob.ID)
	}
	for _, home := range []string{"/home/alice", "/home/bob"} {
		_, anchor, err := detectorLocation(at(home), home)
		if want := "key:/projects/~0~1work~1acme/mcpServers/github"; err != nil || anchor != want {
			t.Errorf("detectorLocation(home %s) anchor = %q, %v; want %q", home, anchor, err, want)
		}
	}
}
