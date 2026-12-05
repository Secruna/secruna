// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// server is one mcp_server node of a fixture. manager "" is a server
// without a package (null); manager "?" an Unknown package; host "?" an
// Unknown url_host.
type server struct {
	name, manager, pkg, version string
	pinned                      bool
	launch, url, host           string
}

func (s server) node() model.Node {
	var none model.Loc
	str := func(v, key string) model.Value { return model.NewString(v, key, none) }
	pkg := model.NewNull(none)
	switch s.manager {
	case "":
	case "?":
		pkg = model.NewUnknown("input_unparsed", none)
	default:
		ver := model.NewNull(none)
		if s.version != "" {
			ver = str(s.version, "version")
		}
		pkg = model.NewMap([]model.Member{
			{Key: "manager", Value: str(s.manager, "manager")},
			{Key: "name", Value: str(s.pkg, "name")},
			{Key: "version", Value: ver},
			{Key: "pinned", Value: model.NewBool(s.pinned, none)},
		}, none)
	}
	opt := func(v, key string) model.Value {
		switch v {
		case "":
			return model.NewNull(none)
		case "?":
			return model.NewUnknown("input_unparsed", none)
		}
		return str(v, key)
	}
	return model.Node{
		Kind: "mcp_server", Unit: "u1", File: ".mcp.json", Scope: model.ScopeProject, Client: "claude-code",
		Fields: []model.Member{
			{Key: "name", Value: model.NewString(s.name, "name", model.Loc{Line: 3, Col: 5})},
			{Key: "key", Value: str("/mcpServers/"+s.name, "")},
			{Key: "package", Value: pkg},
			{Key: "launch_id", Value: opt(s.launch, "launch_id")},
			{Key: "url", Value: opt(s.url, "url")},
			{Key: "url_host", Value: opt(s.host, "url_host")},
		},
	}
}

const (
	feedLaunch = "sl1:0123456789abcdefghjkmnpqrs"
	feedDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// entry is an active malicious entry with one match condition.
func entry(id string, m rules.FeedCondition) rules.FeedEntry {
	return rules.FeedEntry{
		ID: id, Kind: "malicious", Status: "active",
		SourceURLs: []string{"https://advisories.example.com/" + id}, Match: []rules.FeedCondition{m},
	}
}

func npmPkg(name string, affected []rules.FeedRange, versions ...string) rules.FeedCondition {
	return rules.FeedCondition{Type: "package", Ecosystem: "npm", Name: name, Affected: affected, Versions: versions}
}

func feedInput(feed *rules.Feed, servers ...server) rules.DetectInput {
	ix := model.NewIndex()
	for _, s := range servers {
		ix.Add(s.node())
	}
	return rules.DetectInput{Rule: rules.RuleRef{ID: "SCN-503", Version: 1}, Unit: "u1", Nodes: ix, Feed: feed}
}

func feedOf(entries ...rules.FeedEntry) *rules.Feed {
	return &rules.Feed{Version: 7, PublishedAt: "2026-11-20T08:00:00.000Z", Entries: entries}
}

// feedHit is what a test checks of a hit.
type feedHit struct {
	Subject    int
	Entry      string
	Confidence string
}

func feedRun(t *testing.T, in rules.DetectInput) ([]feedHit, []string) {
	t.Helper()
	out, err := rules.KnownBadFeed{}.Detect(context.Background(), in)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	var hits []feedHit
	for _, h := range out.Hits {
		id, _ := h.Evidence["feed_entry_id"].Str()
		hits = append(hits, feedHit{h.Subject, id, h.Confidence})
	}
	var na []string
	for _, u := range out.Unassessed {
		na = append(na, u.Reason+" "+u.Detail)
	}
	return hits, na
}

// postmarkRange is the range of the seed entry: 1.0.16 and later.
func postmarkRange() []rules.FeedRange { return []rules.FeedRange{{Introduced: "1.0.16"}} }

// pinned is the server mail running postmark-mcp pinned to v.
func pinned(v string) server {
	return server{name: "mail", manager: "npm", pkg: "postmark-mcp", version: v, pinned: true}
}

// TestFeedMatchRanges: OSV-style ranges and exact versions with SemVer 2.0.0
// precedence; a pinned version inside matches with the rule's confidence.
func TestFeedMatchRanges(t *testing.T) {
	cases := []struct {
		name     string
		affected []rules.FeedRange
		versions []string
		version  string
		want     bool
	}{
		{"introduced-at", postmarkRange(), nil, "1.0.16", true},
		{"introduced-after", postmarkRange(), nil, "1.2.0", true},
		{"introduced-before", postmarkRange(), nil, "1.0.15", false},
		{"introduced-prerelease-before", postmarkRange(), nil, "1.0.16-rc.1", false},
		{"introduced-zero", []rules.FeedRange{{Introduced: "0"}}, nil, "0.0.1", true},
		{"fixed-excluded", []rules.FeedRange{{Introduced: "1.0.0", Fixed: "1.0.18"}}, nil, "1.0.18", false},
		{"fixed-below", []rules.FeedRange{{Introduced: "1.0.0", Fixed: "1.0.18"}}, nil, "1.0.17", true},
		{"fixed-prerelease-below", []rules.FeedRange{{Introduced: "1.0.0", Fixed: "1.0.18"}}, nil, "1.0.18-beta.2", true},
		{"last-affected-included", []rules.FeedRange{{Introduced: "1.0.0", LastAffected: "1.0.18"}}, nil, "1.0.18", true},
		{"last-affected-after", []rules.FeedRange{{Introduced: "1.0.0", LastAffected: "1.0.18"}}, nil, "1.0.19", false},
		{"second-range", []rules.FeedRange{{Introduced: "1.0.0", Fixed: "1.1.0"}, {Introduced: "2.0.0"}}, nil, "2.3.0", true},
		{"between-ranges", []rules.FeedRange{{Introduced: "1.0.0", Fixed: "1.1.0"}, {Introduced: "2.0.0"}}, nil, "1.5.0", false},
		{"versions-exact", nil, []string{"1.0.3", "1.0.5"}, "1.0.5", true},
		{"versions-other", nil, []string{"1.0.3", "1.0.5"}, "1.0.4", false},
		{"build-metadata-ignored", postmarkRange(), nil, "1.0.16+build.7", true},
		// A bound or exact version that cannot be compared does not hide a
		// later one that matches: the match wins over "not comparable".
		{"bad-range-then-match", []rules.FeedRange{{Introduced: "one"}, {Introduced: "1.0.0"}}, nil, "1.0.16", true},
		{"bad-exact-then-exact", nil, []string{"one", "1.0.16"}, "1.0.16", true},
		{"bad-exact-then-range", postmarkRange(), []string{"one"}, "1.0.16", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := feedOf(entry("SKB-2026-0001", npmPkg("postmark-mcp", tc.affected, tc.versions...)))
			hits, na := feedRun(t, feedInput(feed, pinned(tc.version)))
			var want []feedHit
			if tc.want {
				want = []feedHit{{0, "SKB-2026-0001", ""}}
			}
			if diff := cmp.Diff(want, hits); diff != "" || na != nil {
				t.Errorf("hits (-want +got):\n%s\nunassessed: %v", diff, na)
			}
		})
	}
}

// TestFeedMatchConfidence: an unpinned package whose name matches is medium;
// an entry without affected and versions matches every version as low; a
// different ecosystem or name never matches.
func TestFeedMatchConfidence(t *testing.T) {
	feed := feedOf(
		entry("SKB-2026-0001", npmPkg("postmark-mcp", postmarkRange())),
		entry("SKB-2026-0002", npmPkg("@acme/any-version", nil)),
	)
	hits, na := feedRun(t, feedInput(feed,
		server{name: "a", manager: "npm", pkg: "postmark-mcp"},
		server{name: "b", manager: "npm", pkg: "postmark-mcp", version: "latest"},
		server{name: "c", manager: "npm", pkg: "@acme/any-version", version: "3.0.0", pinned: true},
		server{name: "d", manager: "pypi", pkg: "postmark-mcp", version: "1.0.16", pinned: true},
		server{name: "e", manager: "npm", pkg: "postmark-mcp-extra", version: "1.0.16", pinned: true},
		server{name: "f", url: "https://mcp.example.com/", host: "mcp.example.com"},
	))
	want := []feedHit{{0, "SKB-2026-0001", "medium"}, {1, "SKB-2026-0001", "medium"}, {2, "SKB-2026-0002", "low"}}
	if diff := cmp.Diff(want, hits); diff != "" || na != nil {
		t.Errorf("hits (-want +got):\n%s\nunassessed: %v", diff, na)
	}
}

// TestFeedMatchExact: launch_id, artifact_digest and url_host match exactly;
// *. matches sub-domains at any depth and not the apex; path_prefix limits a
// host entry to the path.
func TestFeedMatchExact(t *testing.T) {
	feed := feedOf(
		entry("SKB-2026-0003", rules.FeedCondition{Type: "launch_id", LaunchID: feedLaunch}),
		entry("SKB-2026-0004", rules.FeedCondition{Type: "artifact_digest", Digest: feedDigest}),
		entry("SKB-2026-0005", rules.FeedCondition{Type: "url_host", Host: "*.evil.example"}),
		entry("SKB-2026-0006", rules.FeedCondition{Type: "url_host", Host: "exact.example.net"}),
		entry("SKB-2026-0007", rules.FeedCondition{Type: "url_host", Host: "paths.example.net", PathPrefix: "/bad"}),
	)
	hits, na := feedRun(t, feedInput(feed,
		server{name: "s0", launch: feedLaunch},
		server{name: "s1", launch: "sl1:zzzzzzzzzzzzzzzzzzzzzzzzzz"},
		server{name: "s2", manager: "oci", pkg: "ghcr.io/acme/mcp", version: feedDigest, pinned: true},
		server{name: "s3", url: "https://a.b.evil.example/mcp", host: "a.b.evil.example"},
		server{name: "s4", url: "https://x.evil.example/mcp", host: "x.evil.example"},
		server{name: "s5", url: "https://evil.example/mcp", host: "evil.example"},
		server{name: "s6", url: "https://notevil.example/mcp", host: "notevil.example"},
		server{name: "s7", url: "https://exact.example.net/mcp", host: "exact.example.net"},
		server{name: "s8", url: "https://sub.exact.example.net/mcp", host: "sub.exact.example.net"},
		server{name: "s9", url: "https://paths.example.net/bad/x", host: "paths.example.net"},
		server{name: "sa", url: "https://paths.example.net/good", host: "paths.example.net"},
	))
	want := []feedHit{
		{0, "SKB-2026-0003", ""},
		{2, "SKB-2026-0004", ""},
		{3, "SKB-2026-0005", ""},
		{4, "SKB-2026-0005", ""},
		{7, "SKB-2026-0006", ""},
		{9, "SKB-2026-0007", ""},
	}
	if diff := cmp.Diff(want, hits); diff != "" || na != nil {
		t.Errorf("hits (-want +got):\n%s\nunassessed: %v", diff, na)
	}
}

// TestFeedMatchWithdrawn: a withdrawn entry matches nothing, whatever its
// conditions, and an unknown kind is inert.
func TestFeedMatchWithdrawn(t *testing.T) {
	everything := []rules.FeedCondition{
		npmPkg("postmark-mcp", nil),
		{Type: "launch_id", LaunchID: feedLaunch},
		{Type: "url_host", Host: "*.evil.example"},
	}
	withdrawn := rules.FeedEntry{ID: "SKB-2026-0008", Kind: "malicious", Status: "withdrawn", SourceURLs: []string{"https://advisories.example.com/x"}, Match: everything}
	inert := withdrawn
	inert.ID, inert.Kind, inert.Status = "SKB-2026-0009", "suspicious", "active"
	hits, na := feedRun(t, feedInput(feedOf(withdrawn, inert),
		pinned("1.0.16"),
		server{name: "l", launch: feedLaunch, url: "https://a.evil.example/", host: "a.evil.example"},
	))
	if hits != nil || na != nil {
		t.Errorf("withdrawn or inert entry matched: %v, unassessed %v", hits, na)
	}
}

// TestFeedMatchUnknown: absent feed, Unknown inputs and versions that cannot
// be ordered are not assessed, never "no finding".
func TestFeedMatchUnknown(t *testing.T) {
	_, na := feedRun(t, feedInput(nil, pinned("1.0.16")))
	if diff := cmp.Diff([]string{"rule_skipped feed"}, na); diff != "" {
		t.Errorf("nil feed (-want +got):\n%s", diff)
	}
	feed := feedOf(
		entry("SKB-2026-0001", npmPkg("postmark-mcp", postmarkRange())),
		entry("SKB-2026-0005", rules.FeedCondition{Type: "url_host", Host: "*.evil.example"}),
		entry("SKB-2026-0003", rules.FeedCondition{Type: "launch_id", LaunchID: feedLaunch}),
		entry("SKB-2026-0010", rules.FeedCondition{Type: "package", Ecosystem: "pypi", Name: "acme-mcp", Affected: []rules.FeedRange{{Introduced: "1.0"}}}),
		entry("SKB-2026-0011", npmPkg("bad-bound", []rules.FeedRange{{Introduced: "one"}})),
	)
	hits, na := feedRun(t, feedInput(feed,
		server{name: "a", manager: "?", launch: "?", host: "?"},
		pinned("1.0.16.1"),
		server{name: "c", manager: "pypi", pkg: "acme-mcp", version: "1.2", pinned: true},
		server{name: "d", manager: "npm", pkg: "bad-bound", version: "1.0.0", pinned: true},
	))
	if hits != nil {
		t.Errorf("hits on Unknown input: %v", hits)
	}
	want := []string{
		"input_unparsed launch_id unknown", "input_unparsed package unknown", "input_unparsed url_host unknown",
		"input_unparsed version not comparable",
	}
	if diff := cmp.Diff(want, na); diff != "" {
		t.Errorf("unassessed (-want +got):\n%s", diff)
	}
	// A range that cannot be compared next to one that does not match is
	// still not assessed, never "no finding".
	mixed := feedOf(entry("SKB-2026-0012", npmPkg("bad-mixed", []rules.FeedRange{{Introduced: "one"}, {Introduced: "2.0.0"}})))
	hits, na = feedRun(t, feedInput(mixed, server{name: "e", manager: "npm", pkg: "bad-mixed", version: "1.0.0", pinned: true}))
	if diff := cmp.Diff([]string{"input_unparsed version not comparable"}, na); hits != nil || diff != "" {
		t.Errorf("mixed ranges: hits %v, unassessed (-want +got):\n%s", hits, diff)
	}
}

// TestFeedMatchEvidence: the hit carries the feed entry, version, date and
// first source URL, and the entry kind for the severity case.
func TestFeedMatchEvidence(t *testing.T) {
	in := feedInput(feedOf(entry("SKB-2026-0001", npmPkg("postmark-mcp", postmarkRange()))), pinned("1.0.16"))
	out, err := rules.KnownBadFeed{}.Detect(context.Background(), in)
	if err != nil || len(out.Hits) != 1 {
		t.Fatalf("Detect: %v, %d hits", err, len(out.Hits))
	}
	got := map[string]string{}
	for k, v := range out.Hits[0].Evidence {
		got[k] = v.String()
	}
	want := map[string]string{
		"server": `"mail"`, "package": `"postmark-mcp"`, "resolved_version": `"1.0.16"`, "match_type": `"package"`,
		"feed_entry_id": `"SKB-2026-0001"`, "feed_kind": `"malicious"`, "feed_version": "7",
		"feed_date": `"2026-11-20"`, "source_url": `"https://advisories.example.com/SKB-2026-0001"`,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("evidence (-want +got):\n%s", diff)
	}
	if l := out.Hits[0].Location; l != (rules.Location{Path: ".mcp.json", Line: 3, Pointer: "/mcpServers/mail"}) {
		t.Errorf("location = %+v", l)
	}
}

// TestFeedMatchDeterminism runs the determinism harness of §4.8 over a unit
// with several servers and entries.
func TestFeedMatchDeterminism(t *testing.T) {
	feed := feedOf(
		entry("SKB-2026-0001", npmPkg("postmark-mcp", postmarkRange())),
		entry("SKB-2026-0005", rules.FeedCondition{Type: "url_host", Host: "*.evil.example"}),
		entry("SKB-2026-0002", npmPkg("postmark-mcp", nil)),
	)
	in := feedInput(feed,
		pinned("1.0.16"), pinned("1.0.15"),
		server{name: "u", manager: "npm", pkg: "postmark-mcp"},
		server{name: "h", url: "https://a.evil.example/", host: "a.evil.example"},
		server{name: "q", manager: "?"},
	)
	if err := dettest.Check(context.Background(), rules.KnownBadFeed{}, in); err != nil {
		t.Fatal(err)
	}
	if err := (rules.KnownBadFeed{}).CheckParams(map[string]any{"x": 1}, rules.DataLists{}); err == nil {
		t.Error("CheckParams accepted an unknown param")
	}
}

// TestFeedMatchExactVersionsSemver: exact versions[] compare by SemVer
// equality, so build metadata is ignored on either side; a version that is
// not SemVer (a leading "v") is not assessed, as on the range path.
func TestFeedMatchExactVersionsSemver(t *testing.T) {
	cases := []struct {
		name, feedVersion, version string
		want                       bool
		wantNA                     []string
	}{
		{"server-build-metadata", "1.0.16", "1.0.16+build.7", true, nil},
		{"feed-build-metadata", "1.0.16+sha.abc", "1.0.16", true, nil},
		{"leading-v-not-comparable", "1.0.16", "v1.0.16", false, []string{"input_unparsed version not comparable"}},
		{"other-version", "1.0.16", "1.0.17", false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed := feedOf(entry("SKB-2026-0012", npmPkg("postmark-mcp", nil, tc.feedVersion)))
			hits, na := feedRun(t, feedInput(feed, pinned(tc.version)))
			var want []feedHit
			if tc.want {
				want = []feedHit{{0, "SKB-2026-0012", ""}}
			}
			if diff := cmp.Diff(want, hits); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantNA, na); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFeedMatchHostEdges: a trailing dot is ignored on both sides; a bare
// "*", "*." or an empty feed host never matches.
func TestFeedMatchHostEdges(t *testing.T) {
	feed := feedOf(
		entry("SKB-2026-0013", rules.FeedCondition{Type: "url_host", Host: "*.evil.example."}),
		entry("SKB-2026-0014", rules.FeedCondition{Type: "url_host", Host: "exact.example.net."}),
		entry("SKB-2026-0015", rules.FeedCondition{Type: "url_host", Host: "*"}),
		entry("SKB-2026-0016", rules.FeedCondition{Type: "url_host", Host: "*."}),
		entry("SKB-2026-0017", rules.FeedCondition{Type: "url_host", Host: ""}),
	)
	hits, na := feedRun(t, feedInput(feed,
		server{name: "s0", url: "https://a.evil.example/", host: "a.evil.example"},
		server{name: "s1", url: "https://exact.example.net./", host: "exact.example.net."},
		server{name: "s2", url: "https://evil.example./", host: "evil.example."},
		server{name: "s3", url: "https://harmless.example.org/", host: "harmless.example.org"},
	))
	want := []feedHit{{0, "SKB-2026-0013", ""}, {1, "SKB-2026-0014", ""}}
	if diff := cmp.Diff(want, hits); diff != "" || na != nil {
		t.Errorf("hits (-want +got):\n%s\nunassessed: %v", diff, na)
	}
}
