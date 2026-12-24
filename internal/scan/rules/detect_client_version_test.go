// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// client is one client node of a fixture; version "" is Unknown.
type client struct {
	name    string
	version string
	paths   []string
}

func (c client) node() model.Node {
	var none model.Loc
	version := model.NewUnknown("not_detected", none)
	if c.version != "" {
		version = model.NewString(c.version, "version", none)
	}
	paths := make([]model.Value, 0, len(c.paths))
	for _, p := range c.paths {
		paths = append(paths, model.NewString(p, "", none))
	}
	return model.Node{
		Kind: "client", Unit: "u1", Scope: model.ScopeProject, Client: c.name,
		Fields: []model.Member{
			{Key: "name", Value: model.NewString(c.name, "", none)},
			{Key: "config_paths", Value: model.NewList(paths, none)},
			{Key: "version", Value: version},
		},
	}
}

// advisories of the fixtures: two for claude-code, one for cursor with an
// introduced_in, none for codex.
func clientFeed() *rules.Feed {
	return &rules.Feed{Version: 3, PublishedAt: "2026-11-20T08:00:00.000Z", ClientAdvisories: []rules.ClientAdvisory{
		{Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: "1.0.111", Severity: "high", SourceURL: "https://advisories.example.com/a"},
		{Client: "claude-code", AdvisoryID: "GHSA-dddd-ffff-gggg", FixedIn: "2.0.65", Severity: "high", SourceURL: "https://advisories.example.com/b"},
		{Client: "cursor", AdvisoryID: "CVE-2025-0001", IntroducedIn: "1.0.0", FixedIn: "1.3.9", Severity: "high", SourceURL: "https://advisories.example.com/c"},
	}}
}

func clientInput(f *rules.Feed, cs ...client) rules.DetectInput {
	ix := model.NewIndex()
	for _, c := range cs {
		ix.Add(c.node())
	}
	return rules.DetectInput{Rule: rules.RuleRef{ID: "SCN-707", Version: 1}, Unit: "u1", Nodes: ix, Feed: f}
}

// clientHit is what a test checks of a hit.
type clientHit struct {
	Subject                                    int
	Path, Client, Installed, Advisory, FixedIn string
	Result                                     string
}

func clientHits(out rules.DetectOutput) []clientHit {
	str := func(v model.Value) string { s, _ := v.Str(); return s }
	var got []clientHit
	for _, h := range out.Hits {
		got = append(got, clientHit{
			Subject: h.Subject, Path: h.Location.Path, Client: str(h.Evidence["client"]),
			Installed: str(h.Evidence["installed_version"]), Advisory: str(h.Evidence["advisory_id"]),
			FixedIn: str(h.Evidence["fixed_in"]), Result: str(h.Evidence["result"]),
		})
	}
	return got
}

const notRecognised = "version not recognised"

func below(fixed, id string) string { return "below fixed_in " + fixed + " of " + id }

// TestClientVersionBoundaries: below fixed_in is a hit, equal and above are
// not; introduced_in is inclusive; each advisory of the client is judged on
// its own.
func TestClientVersionBoundaries(t *testing.T) {
	t.Parallel()
	cc := []string{".claude/settings.json"}
	tests := []struct {
		name string
		c    client
		want []clientHit
	}{
		{"below both", client{"claude-code", "1.0.110", cc}, []clientHit{
			{0, ".claude/settings.json", "claude-code", "1.0.110", "GHSA-aaaa-bbbb-cccc", "1.0.111", below("1.0.111", "GHSA-aaaa-bbbb-cccc")},
			{0, ".claude/settings.json", "claude-code", "1.0.110", "GHSA-dddd-ffff-gggg", "2.0.65", below("2.0.65", "GHSA-dddd-ffff-gggg")},
		}},
		{"equal to the first fixed_in", client{"claude-code", "1.0.111", cc}, []clientHit{
			{0, ".claude/settings.json", "claude-code", "1.0.111", "GHSA-dddd-ffff-gggg", "2.0.65", below("2.0.65", "GHSA-dddd-ffff-gggg")},
		}},
		{"one below the second", client{"claude-code", "2.0.64", cc}, []clientHit{
			{0, ".claude/settings.json", "claude-code", "2.0.64", "GHSA-dddd-ffff-gggg", "2.0.65", below("2.0.65", "GHSA-dddd-ffff-gggg")},
		}},
		{"equal to the last fixed_in", client{"claude-code", "2.0.65", cc}, nil},
		{"above every fixed_in", client{"claude-code", "10.0.0", cc}, nil},
		{"numeric not lexical order", client{"claude-code", "2.0.100", cc}, nil},
		{"cursor below introduced_in", client{"cursor", "0.9.9", []string{".cursor/mcp.json"}}, nil},
		{"cursor at introduced_in", client{"cursor", "1.0.0", []string{".cursor/mcp.json"}}, []clientHit{
			{0, ".cursor/mcp.json", "cursor", "1.0.0", "CVE-2025-0001", "1.3.9", below("1.3.9", "CVE-2025-0001")},
		}},
		{"cursor at fixed_in", client{"cursor", "1.3.9", []string{".cursor/mcp.json"}}, nil},
		{"codex has no advisory", client{"codex", "0.0.1", []string{".codex/config.toml"}}, nil},
		{"codex unknown version, no advisory", client{"codex", "", []string{".codex/config.toml"}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.ClientVersionAdvisory{}, clientInput(clientFeed(), tc.c))
			if diff := cmp.Diff(tc.want, clientHits(out)); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// TestClientVersionSchemes: every client (claude-code, codex, cursor) takes
// strict numeric MAJOR.MINOR.PATCH; anything else
// is info "version not recognised" for each advisory of the client, never
// vulnerable and never silently clean.
func TestClientVersionSchemes(t *testing.T) {
	t.Parallel()
	f := clientFeed()
	f.ClientAdvisories = append(f.ClientAdvisories, rules.ClientAdvisory{
		Client: "codex", AdvisoryID: "GHSA-hhhh-jjjj-mmmm", FixedIn: "0.5.0", Severity: "high", SourceURL: "https://advisories.example.com/d",
	})
	paths := map[string]string{"claude-code": ".claude/settings.json", "cursor": ".cursor/mcp.json", "codex": ".codex/config.toml"}
	advisories := map[string][][2]string{
		"claude-code": {{"GHSA-aaaa-bbbb-cccc", "1.0.111"}, {"GHSA-dddd-ffff-gggg", "2.0.65"}},
		"cursor":      {{"CVE-2025-0001", "1.3.9"}},
		"codex":       {{"GHSA-hhhh-jjjj-mmmm", "0.5.0"}},
	}
	for _, name := range []string{"claude-code", "cursor", "codex"} {
		for _, v := range []string{
			"2.1.0-dev+local", "1.0.0-beta", "1.0.0+build", "v1.0.0", "1.0", "1", "1.0.0.1", "01.0.0", "1.00.0",
			"1.0.x", " 1.0.0", "1.0.0 (Claude Code)", "-1.0.0", "1..0", "99999999999999999999.0.0",
		} {
			t.Run(name+"/"+v, func(t *testing.T) {
				t.Parallel()
				out := dettest.Run(t, rules.ClientVersionAdvisory{}, clientInput(f, client{name, v, []string{paths[name]}}))
				var want []clientHit
				for _, a := range advisories[name] {
					want = append(want, clientHit{0, paths[name], name, v, a[0], a[1], notRecognised})
				}
				if diff := cmp.Diff(want, clientHits(out)); diff != "" {
					t.Errorf("hits (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestClientVersionNotAssessed (fail closed): an Unknown version of a client
// with advisories, a missing feed, an advisory whose fixed_in or
// introduced_in does not parse, and a client with no relative config path
// are not assessed, never "no finding".
func TestClientVersionNotAssessed(t *testing.T) {
	t.Parallel()
	bad := func(fixed, introduced string) *rules.Feed {
		return &rules.Feed{ClientAdvisories: []rules.ClientAdvisory{{
			Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: fixed, IntroducedIn: introduced, SourceURL: "https://advisories.example.com/a",
		}}}
	}
	cc := client{"claude-code", "1.0.0", []string{".claude/settings.json"}}
	tests := []struct {
		name string
		in   rules.DetectInput
		want []rules.Unassessed
	}{
		{"no feed", clientInput(nil, cc), []rules.Unassessed{{Reason: "rule_skipped", Detail: "feed"}}},
		{
			"unknown version", clientInput(clientFeed(), client{"claude-code", "", []string{".claude/settings.json"}}),
			[]rules.Unassessed{{Path: ".claude/settings.json", Reason: "rule_skipped", Detail: "version unknown"}},
		},
		{
			"fixed_in does not parse", clientInput(bad("1.0", ""), cc),
			[]rules.Unassessed{{Path: ".claude/settings.json", Reason: "rule_skipped", Detail: "advisory not comparable"}},
		},
		{
			"fixed_in is a pre-release", clientInput(bad("1.0.1-rc.1", ""), cc),
			[]rules.Unassessed{{Path: ".claude/settings.json", Reason: "rule_skipped", Detail: "advisory not comparable"}},
		},
		{
			"introduced_in does not parse", clientInput(bad("1.0.1", "x"), cc),
			[]rules.Unassessed{{Path: ".claude/settings.json", Reason: "rule_skipped", Detail: "advisory not comparable"}},
		},
		{
			"only a managed path", clientInput(clientFeed(), client{"claude-code", "1.0.0", []string{"/etc/claude-code/managed-settings.json"}}),
			[]rules.Unassessed{{Reason: "rule_skipped", Detail: "no location"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.ClientVersionAdvisory{}, tc.in)
			if len(out.Hits) != 0 {
				t.Errorf("hits = %+v, want none", clientHits(out))
			}
			if diff := cmp.Diff(tc.want, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestClientVersionUserNodes: only the unit's own client nodes are judged. A
// client node of UserNodes, affected or of unknown version, gives no record
// here, because the user unit judges it; the unit's own client still does.
func TestClientVersionUserNodes(t *testing.T) {
	t.Parallel()
	in := clientInput(clientFeed(), client{"cursor", "1.2.0", []string{".cursor/mcp.json"}})
	in.UserNodes = model.NewIndex(
		client{"claude-code", "1.0.110", []string{".claude/settings.json"}}.node(),
		client{"cursor", "", []string{".cursor/cli.json"}}.node(),
	)
	out := dettest.Run(t, rules.ClientVersionAdvisory{}, in)
	want := []clientHit{{0, ".cursor/mcp.json", "cursor", "1.2.0", "CVE-2025-0001", "1.3.9", below("1.3.9", "CVE-2025-0001")}}
	if diff := cmp.Diff(want, clientHits(out)); diff != "" {
		t.Errorf("hits (-want +got):\n%s", diff)
	}
	if len(out.Unassessed) != 0 {
		t.Errorf("unassessed = %+v, want none", out.Unassessed)
	}
}

// TestClientVersionDeterminism: several clients in one unit through the
// determinism harness (shuffled node order, repeated runs); the hits are in
// CompareHits order and the subject is the client's node.
func TestClientVersionDeterminism(t *testing.T) {
	t.Parallel()
	in := clientInput(clientFeed(),
		client{"codex", "0.1.0", []string{".codex/config.toml"}},
		client{"cursor", "1.2.0", []string{".cursor/mcp.json", ".cursor/cli.json"}},
		client{"claude-code", "2.1.0-dev+local", []string{".claude/settings.local.json", ".claude/settings.json"}},
	)
	got := clientHits(dettest.Run(t, rules.ClientVersionAdvisory{}, in))
	want := []clientHit{
		{2, ".claude/settings.json", "claude-code", "2.1.0-dev+local", "GHSA-aaaa-bbbb-cccc", "1.0.111", notRecognised},
		{2, ".claude/settings.json", "claude-code", "2.1.0-dev+local", "GHSA-dddd-ffff-gggg", "2.0.65", notRecognised},
		{1, ".cursor/cli.json", "cursor", "1.2.0", "CVE-2025-0001", "1.3.9", below("1.3.9", "CVE-2025-0001")},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hits (-want +got):\n%s", diff)
	}
}

// TestClientVersionContract: the detector's name, version, kinds and params.
func TestClientVersionContract(t *testing.T) {
	t.Parallel()
	d := rules.ClientVersionAdvisory{}
	if d.Name() != "client_version_advisory" || d.Version() != 1 || !cmp.Equal(d.Kinds(), []string{"client"}) {
		t.Errorf("contract = %q v%d %v", d.Name(), d.Version(), d.Kinds())
	}
	if d.CheckParams(map[string]any{}, rules.DataLists{}) != nil || d.CheckParams(map[string]any{"x": 1}, rules.DataLists{}) == nil {
		t.Error("CheckParams must accept no params and refuse any")
	}
}
