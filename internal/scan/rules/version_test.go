// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// comparators are the three version orderings of scan-engine §8.8, by
// ecosystem.
type comparator struct {
	name    string
	compare func(a, b string) (int, error)
}

func comparators() []comparator {
	return []comparator{
		{"npm", compareSemver},
		{"pypi", comparePEP440},
		{"nuget", compareNuGet},
	}
}

// checkChain asserts that every pair of a strictly ascending chain compares
// as its positions do, both ways.
func checkChain(t *testing.T, name string, compare func(a, b string) (int, error), chain []string) {
	t.Helper()
	for i := range chain {
		for j := range chain {
			got, err := compare(chain[i], chain[j])
			if err != nil {
				t.Fatalf("%s(%q, %q): %v", name, chain[i], chain[j], err)
			}
			if want := cmpInt(i, j); got != want {
				t.Errorf("%s(%q, %q) = %d, want %d", name, chain[i], chain[j], got, want)
			}
		}
	}
}

func cmpInt(i, j int) int {
	switch {
	case i < j:
		return -1
	case i > j:
		return 1
	}
	return 0
}

// TestPEP440Ordering: the ordering examples of the PEP 440 specification
// (version scheme, summary of permitted suffixes and relative ordering;
// epochs; local versions) hold for every pair of each chain.
func TestPEP440Ordering(t *testing.T) {
	chains := [][]string{
		{"1.0.dev1", "1.0a1", "1.0", "1.0.post1"},
		{
			"1.dev0", "1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2",
			"1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7",
			"1.0+5", "1.0.post456.dev34", "1.0.post456", "1.0.15", "1.1.dev1",
		},
		{"0.9", "1.0", "1.1", "1.10", "2.0", "2013.10", "2014.04"},
		{"2013.10", "2014.04", "1!1.0", "1!1.1", "2!0.1"},
		{"1.0", "1.0+local", "1.0+local.1", "1.0+local.2", "1.0+1"},
	}
	for _, chain := range chains {
		checkChain(t, "comparePEP440", comparePEP440, chain)
	}
}

// TestPEP440Equal: normalisation of PEP 440 (trailing zeros, case,
// spellings, separators, implicit numbers, leading "v", leading zeros, white
// space around the version).
func TestPEP440Equal(t *testing.T) {
	for _, tc := range [][2]string{
		{"1.0", "1.0.0"},
		{"1", "1.0.0.0"},
		{"0!1.0", "1.0"},
		{"v1.0", "1.0"},
		{"1.0A1", "1.0a1"},
		{"1.0alpha1", "1.0a1"},
		{"1.0beta2", "1.0b2"},
		{"1.0c1", "1.0rc1"},
		{"1.0pre1", "1.0rc1"},
		{"1.0preview1", "1.0rc1"},
		{"1.0-a.1", "1.0a1"},
		{"1.0a", "1.0a0"},
		{"1.0-1", "1.0.post1"},
		{"1.0rev1", "1.0.post1"},
		{"1.0r", "1.0.post0"},
		{"1.0dev", "1.0.dev0"},
		{"01.002", "1.2"},
		{"1.0+ABC", "1.0+abc"},
		{"1.0+a-b_c", "1.0+a.b.c"},
		{"1.0+01", "1.0+1"},
		{"01!1.0", "1!1.0"},
		{"000!1.0", "1.0"},
		{" 1.0", "1.0"},
		{"1.0 \t\n\r\f\v", "1.0"},
		{"\n v1.0a1 ", "1.0a1"},
	} {
		got, err := comparePEP440(tc[0], tc[1])
		if err != nil || got != 0 {
			t.Errorf("comparePEP440(%q, %q) = %d, %v; want 0, nil", tc[0], tc[1], got, err)
		}
	}
}

// TestNuGetOrdering: NuGet version ordering: four numeric parts, missing
// parts are zero, pre-release labels case-insensitive, numeric labels
// numerically and below alphanumeric ones, metadata ignored.
func TestNuGetOrdering(t *testing.T) {
	chains := [][]string{
		{"1.0", "1.0.1", "1.0.1.1", "1.1", "1.10", "2.0.0.0"},
		{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-Beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-RC.1", "1.0.0"},
		{"1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-a"},
		{"1.0.0.1-rc", "1.0.0.1", "1.0.0.2-beta"},
	}
	for _, chain := range chains {
		checkChain(t, "compareNuGet", compareNuGet, chain)
	}
}

// TestNuGetEqual: acceptance criterion 2 and normalisation.
func TestNuGetEqual(t *testing.T) {
	for _, tc := range [][2]string{
		{"1.0.0-Beta", "1.0.0-beta"},
		{"1.0", "1.0.0.0"},
		{"1.0", "1.0.0"},
		{"1.0.0+build.1", "1.0.0"},
		{"01.0", "1.0"},
		{"1.0.0-RC.1+x", "1.0.0-rc.1"},
		{"1", "1.0.0.0"},
	} {
		got, err := compareNuGet(tc[0], tc[1])
		if err != nil || got != 0 {
			t.Errorf("compareNuGet(%q, %q) = %d, %v; want 0, nil", tc[0], tc[1], got, err)
		}
	}
}

// TestVersionInvalid: what an ecosystem's rules do not allow is an error,
// never an order (fail closed: the detector reports not assessed).
func TestVersionInvalid(t *testing.T) {
	cases := map[string][]string{
		"pypi": {
			"", "latest", "1.0-", "1.0+", "1.0+a..b", "1!", "!1.0", "1.0a1b2", "1..0", ".1", "1.0.", "^1.0",
			"1.*", "1.0 extra", "1.0+a+b", "a1.0", "1.0dev1dev2", string(make([]byte, 300)),
			" ", "1. 0", "1 !1.0", "1.0\u00a0", "1.0" + strings.Repeat(" ", maxVersionLen),
		},
		"nuget": {
			"", "latest", "1.0.0.0.0", "v1.0", "1.0-", "1.0-beta..1", "1.0-be_ta", "1.0+", "1.0.0-01",
			"-1.0", "1..0", "1.0.", "2147483648.0", "1.0 ", "1.0-a+b+c", string(make([]byte, 300)),
		},
	}
	for _, c := range comparators() {
		for _, v := range cases[c.name] {
			if _, err := c.compare(v, "1.0"); err == nil {
				t.Errorf("%s: %q accepted as a version", c.name, v)
			}
			if _, err := c.compare("1.0", v); err == nil {
				t.Errorf("%s: %q accepted as a version (second argument)", c.name, v)
			}
		}
	}
}

// propertyVersions is a corpus of parsable versions per ecosystem with
// equal, adjacent and distant pairs.
func propertyVersions() map[string][]string {
	return map[string][]string{
		"npm": {"0.0.0", "1.0.0", "1.0.0-0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-1", "1.0.0+b", "2.0.0", "1.10.0"},
		"pypi": {
			"1.0", "1.0.0", "1.0.dev1", "1.0a1", "1.0a1.dev2", "1.0a1.post1", "1.0rc1", "1.0.post1", "1.0.post1.dev1",
			"1!0.1", "1.0+abc", "1.0+1", "1.0+abc.1", "1.0a1+x", "0.9", "1.1.dev0", "2013.10",
		},
		"nuget": {
			"1.0", "1.0.0.0", "1.0.0.1", "1.0.0-beta", "1.0.0-BETA", "1.0.0-beta.2", "1.0.0-1", "1.0.0-a", "2.0", "1.0.1-rc",
		},
	}
}

// TestVersionTotalOrder: on parsable versions each comparator is a total
// order: reflexive, antisymmetric and transitive (property test).
func TestVersionTotalOrder(t *testing.T) {
	for _, c := range comparators() {
		vs := propertyVersions()[c.name]
		order := func(a, b string) int {
			d, err := c.compare(a, b)
			if err != nil {
				t.Fatalf("%s(%q, %q): %v", c.name, a, b, err)
			}
			return d
		}
		for _, a := range vs {
			if order(a, a) != 0 {
				t.Errorf("%s: %q is not equal to itself", c.name, a)
			}
			for _, b := range vs {
				if order(a, b) != -order(b, a) {
					t.Errorf("%s: %q, %q not antisymmetric", c.name, a, b)
				}
				for _, x := range vs {
					ab, bx, ax := order(a, b), order(b, x), order(a, x)
					if ab <= 0 && bx <= 0 && ax > 0 || ab >= 0 && bx >= 0 && ax < 0 {
						t.Errorf("%s: %q, %q, %q not transitive (%d, %d, %d)", c.name, a, b, x, ab, bx, ax)
					}
				}
			}
		}
	}
}

// FuzzVersionCompare: for each of the three comparators any input is an
// order or an error, never a panic; an order is antisymmetric, reflexive
// and transitive over three inputs.
func FuzzVersionCompare(f *testing.F) {
	seeds := []string{"1.0.0", "1.0.0-alpha.1", "1.0", "1.0.dev1", "1!2.0a1.post3.dev4+loc.5", "1.0.0.0-Beta+m", "v1.0", "", "1.0-"}
	for i := range comparators() {
		for _, s := range seeds {
			f.Add(uint8(i), s, "1.0.0-rc.1", "1.0a1")
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, a, b, c string) {
		cps := comparators()
		cp := cps[int(which)%len(cps)]
		ab, errA := cp.compare(a, b)
		ba, errB := cp.compare(b, a)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("%s(%q, %q) errors differ by argument order", cp.name, a, b)
		}
		if errA != nil {
			return
		}
		if ab != -ba {
			t.Fatalf("%s(%q, %q) = %d, reversed %d", cp.name, a, b, ab, ba)
		}
		if self, _ := cp.compare(a, a); self != 0 {
			t.Fatalf("%s(%q, itself) = %d", cp.name, a, self)
		}
		bc, errC := cp.compare(b, c)
		if errC != nil {
			return
		}
		ac, _ := cp.compare(a, c)
		if ab <= 0 && bc <= 0 && ac > 0 || ab >= 0 && bc >= 0 && ac < 0 {
			t.Fatalf("%s: %q, %q, %q not transitive (%d, %d, %d)", cp.name, a, b, c, ab, bc, ac)
		}
	})
}

// TestFeedUnparsableVersion: a pinned PyPI or NuGet version that does not
// parse under its ecosystem's rules, against an entry with ranges, yields
// Unassessed "version not comparable" for that server's file and no finding.
// The parsable controls in the same table are ordered by their ecosystem's
// comparator and match, so the test fails when an ecosystem is not routed to
// its comparator (a blanket "not comparable" passes only the first half).
func TestFeedUnparsableVersion(t *testing.T) {
	notComparable := []Unassessed{{Path: ".mcp.json", Reason: reasonUnparsed, Detail: "version not comparable"}}
	for _, tc := range []struct {
		eco, name, version string
		hits               int
		unassessed         []Unassessed
	}{
		{"pypi", "acme-mcp", "not a version", 0, notComparable},
		{"pypi", "acme-mcp", "1.0+", 0, notComparable},
		{"nuget", "Acme.Mcp", "1.0.0.0.0", 0, notComparable},
		{"nuget", "Acme.Mcp", "1.0-be_ta", 0, notComparable},
		// Controls: valid under the ecosystem's rules, invalid SemVer, inside
		// [0, 2.0) and not listed in versions[].
		{"pypi", "acme-mcp", "1.5.post1", 1, nil},
		{"pypi", "acme-mcp", "2.0rc1", 1, nil},
		{"nuget", "Acme.Mcp", "1.5.0.1", 1, nil},
		{"nuget", "Acme.Mcp", "1.5", 1, nil},
	} {
		out := detectPinned(t, tc.version, FeedCondition{
			Type: "package", Ecosystem: tc.eco, Name: tc.name,
			Affected: []FeedRange{{Introduced: "0", Fixed: "2.0"}}, Versions: []string{"1.0.0"},
		})
		if len(out.Hits) != tc.hits {
			t.Errorf("%s %q: %d findings, want %d", tc.eco, tc.version, len(out.Hits), tc.hits)
		}
		if d := cmp.Diff(tc.unassessed, out.Unassessed); d != "" {
			t.Errorf("%s %q: unassessed (-want +got):\n%s", tc.eco, tc.version, d)
		}
	}
}

// TestFeedComparatorRouting: each ecosystem with an ordering is judged by its
// own comparator; an ecosystem without one (OCI, anything unknown) is not
// assessed against a range.
func TestFeedComparatorRouting(t *testing.T) {
	notComparable := []Unassessed{{Path: ".mcp.json", Reason: reasonUnparsed, Detail: "version not comparable"}}
	noOrdering := []Unassessed{{Path: ".mcp.json", Reason: reasonUnparsed, Detail: "ecosystem has no version ordering"}}
	// Each installed version is below fixed only under its own ecosystem's
	// rules; another ecosystem's comparator rejects it.
	for _, tc := range []struct {
		eco, installed, fixed string
		hits                  int
		unassessed            []Unassessed
	}{
		{"npm", "1.0.0-alpha.x", "1.0.0", 1, nil},
		{"pypi", "1.0.post1", "1.0.1", 1, nil},
		{"nuget", "1.0.0.1", "1.0.1", 1, nil},
		{"npm", "1.0.post1", "1.0.1", 0, notComparable},
		{"npm", "1.0.0.1", "1.0.1", 0, notComparable},
		{"pypi", "1.0.0-alpha.x", "1.0.0", 0, notComparable},
		{"nuget", "1.0.post1", "1.0.1", 0, notComparable},
		{"oci", "1.0.0", "2.0.0", 0, noOrdering},
		{"cargo", "1.0.0", "2.0.0", 0, noOrdering},
		{"PyPI", "1.0.0", "2.0.0", 0, noOrdering},
	} {
		out := detectPinned(t, tc.installed, FeedCondition{
			Type: "package", Ecosystem: tc.eco, Name: "acme-mcp",
			Affected: []FeedRange{{Introduced: "0", Fixed: tc.fixed}},
		})
		if len(out.Hits) != tc.hits {
			t.Errorf("%s %q < %q: %d findings, want %d", tc.eco, tc.installed, tc.fixed, len(out.Hits), tc.hits)
		}
		if d := cmp.Diff(tc.unassessed, out.Unassessed); d != "" {
			t.Errorf("%s %q < %q: unassessed (-want +got):\n%s", tc.eco, tc.installed, tc.fixed, d)
		}
	}
}

// TestFeedRangeNormalisedBounds: a version and range bounds that need their
// ecosystem's normalisation are ordered by value on both ends of the range:
// PEP 440 epochs with leading zeros and white space, NuGet four-part versions
// with metadata.
func TestFeedRangeNormalisedBounds(t *testing.T) {
	epochs := FeedRange{Introduced: "01!1.0", Fixed: "001!2.0"}
	spaced := FeedRange{Introduced: " 1.0", Fixed: "2.0\n"}
	metadata := FeedRange{Introduced: "1.0.0.1+build.1", LastAffected: "1.0.0.3+build.9"}
	for _, tc := range []struct {
		eco, installed string
		affected       FeedRange
		hits           int
	}{
		{"pypi", "1!0.9", epochs, 0},
		{"pypi", "1!1.0", epochs, 1},
		{"pypi", "0001!1.5", epochs, 1},
		{"pypi", "1!2.0", epochs, 0},
		{"pypi", "1.5", epochs, 0},
		{"pypi", "2!1.5", epochs, 0},
		{"pypi", "0.9", spaced, 0},
		{"pypi", "1.0", spaced, 1},
		{"pypi", "2.0", spaced, 0},
		{"nuget", "1.0.0.0+z", metadata, 0},
		{"nuget", "1.0.0.1", metadata, 1},
		{"nuget", "1.0.0.1+a", metadata, 1},
		{"nuget", "1.0.0.3+z", metadata, 1},
		{"nuget", "1.0.0.4+a", metadata, 0},
	} {
		out := detectPinned(t, tc.installed, FeedCondition{
			Type: "package", Ecosystem: tc.eco, Name: "acme-mcp", Affected: []FeedRange{tc.affected},
		})
		if len(out.Hits) != tc.hits || len(out.Unassessed) != 0 {
			t.Errorf("%s %q in %+v: %d findings, %d unassessed; want %d, 0",
				tc.eco, tc.installed, tc.affected, len(out.Hits), len(out.Unassessed), tc.hits)
		}
	}
}

// detectPinned runs the feed detector on one server pinned to version against
// one package condition.
func detectPinned(t *testing.T, version string, cond FeedCondition) DetectOutput {
	t.Helper()
	var none model.Loc
	str := func(v string) model.Value { return model.NewString(v, "", none) }
	ix := model.NewIndex()
	ix.Add(model.Node{
		Kind: "mcp_server", Unit: "u1", File: ".mcp.json", Scope: model.ScopeProject, Client: "claude-code",
		Fields: []model.Member{
			{Key: "name", Value: str("s")},
			{Key: "key", Value: str("/mcpServers/s")},
			{Key: "package", Value: model.NewMap([]model.Member{
				{Key: "manager", Value: str(cond.Ecosystem)},
				{Key: "name", Value: str(cond.Name)},
				{Key: "version", Value: str(version)},
				{Key: "pinned", Value: model.NewBool(true, none)},
			}, none)},
		},
	})
	feed := &Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00Z", Entries: []FeedEntry{{
		ID: "SKB-2026-0001", Kind: "malicious", Status: "active", Match: []FeedCondition{cond},
	}}}
	out, err := KnownBadFeed{}.Detect(context.Background(), DetectInput{Unit: "u1", Nodes: ix, Feed: feed})
	if err != nil {
		t.Fatalf("%s %q: %v", cond.Ecosystem, version, err)
	}
	return out
}

// TestFeedExactVersions: a PyPI or NuGet version listed in an entry's
// versions[] is a finding; so is a version that equals a listed one only
// under its ecosystem's rules (PEP 440 "1.0" == "1.0.0", NuGet
// case-insensitive labels and missing parts).
func TestFeedExactVersions(t *testing.T) {
	ranges := []FeedRange{{Introduced: "0", Fixed: "2.0"}}
	for _, tc := range []struct{ eco, name, installed, listed string }{
		{"pypi", "acme-mcp", "1.0.0", "1.0.0"},
		{"nuget", "Acme.Mcp", "1.0.0-beta", "1.0.0-beta"},
	} {
		out := detectPinned(t, tc.installed, FeedCondition{
			Type: "package", Ecosystem: tc.eco, Name: tc.name, Versions: []string{tc.listed},
		})
		if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
			t.Errorf("%s %q in versions[%q]: %d findings, %d unassessed; want 1, 0",
				tc.eco, tc.installed, tc.listed, len(out.Hits), len(out.Unassessed))
		}
	}
	for _, tc := range []struct{ eco, name, installed, listed string }{
		{"pypi", "acme-mcp", "1.0", "1.0.0"},
		{"pypi", "acme-mcp", "1.0.0a1", "1.0.0-alpha.1"},
		{"nuget", "Acme.Mcp", "1.0.0-Beta", "1.0.0-beta"},
		{"nuget", "Acme.Mcp", "1.0", "1.0.0.0"},
	} {
		out := detectPinned(t, tc.installed, FeedCondition{
			Type: "package", Ecosystem: tc.eco, Name: tc.name, Versions: []string{tc.listed}, Affected: ranges,
		})
		if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
			t.Errorf("%s %q against versions[%q]: %d findings, %d unassessed; want 1, 0",
				tc.eco, tc.installed, tc.listed, len(out.Hits), len(out.Unassessed))
		}
	}
}
