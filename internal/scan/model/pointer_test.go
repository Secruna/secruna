// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func str(s string) Value { return NewString(s, "", Loc{}) }

func m(kv ...any) Value {
	var ms []Member
	for i := 0; i+1 < len(kv); i += 2 {
		ms = append(ms, Member{Key: kv[i].(string), Value: kv[i+1].(Value)})
	}
	return NewMap(ms, Loc{})
}

func l(vs ...Value) Value { return NewList(vs, Loc{}) }

// fixtureNode is an mcp_server-like node. Its members are deliberately not
// in lexical order and the top-level command follows the hooks list, so that
// lexical sorting or a pattern-first walk gives the wrong order.
func fixtureNode() Node {
	return Node{
		Kind:       "mcp_server",
		Unit:       "u1",
		File:       ".mcp.json",
		Scope:      ScopeProject,
		Client:     "claude-code",
		GitTracked: NewBool(true, Loc{}),
		Fields: []Member{
			{Key: "name", Value: str("acme")},
			{Key: "env", Value: m("ZED", str("1"), "ALPHA", str("2"), "MID", str("3"))},
			{Key: "hooks", Value: l(
				m("command", str("a")),
				m("matcher", str("x"), "command", str("b")),
			)},
			{Key: "command", Value: str("npx")},
			{Key: "nested", Value: m("deep", m("command", str("c")), "other", NewInt(3, Loc{}))},
			{Key: "a/b", Value: str("slash")},
			{Key: "t~x", Value: str("tilde")},
		},
	}
}

func resolve(t *testing.T, n Node, ptr string) Resolution {
	t.Helper()
	r, err := n.Resolve(ptr)
	if err != nil {
		t.Fatalf("Resolve(%q): %v", ptr, err)
	}
	return r
}

func TestResolveWildcardsInDocumentOrder(t *testing.T) {
	n := fixtureNode()
	cases := []struct {
		ptr  string
		want []string
	}{
		{"/env/*", []string{"/env/ZED", "/env/ALPHA", "/env/MID"}},
		{"/**/command", []string{"/hooks/0/command", "/hooks/1/command", "/command", "/nested/deep/command"}},
		{"/hooks/*/command", []string{"/hooks/0/command", "/hooks/1/command"}},
		{"/hooks/1/matcher", []string{"/hooks/1/matcher"}},
		{"/a~1b", []string{"/a~1b"}},
		{"/t~0x", []string{"/t~0x"}},
		{"/kind", []string{"/kind"}},
		{"/git_tracked", []string{"/git_tracked"}},
	}
	for _, c := range cases {
		r := resolve(t, n, c.ptr)
		if got := r.Pointers(); !slices.Equal(got, c.want) {
			t.Errorf("Resolve(%q) pointers = %q, want %q", c.ptr, got, c.want)
		}
		if r.Status() != StatusFound {
			t.Errorf("Resolve(%q) status = %v, want found", c.ptr, r.Status())
		}
	}
}

func TestResolveValues(t *testing.T) {
	r := resolve(t, fixtureNode(), "/env/*")
	var got []string
	for _, h := range r.Hits {
		s, ok := h.Value.Str()
		if !ok {
			t.Fatalf("hit %s is not a string", h.Pointer)
		}
		got = append(got, s)
	}
	if want := []string{"1", "2", "3"}; !slices.Equal(got, want) {
		t.Errorf("values = %q, want %q", got, want)
	}
	r = resolve(t, fixtureNode(), "/kind")
	if s, _ := r.Hits[0].Value.Str(); s != "mcp_server" {
		t.Errorf("/kind = %q", s)
	}
}

func TestResolveUnknownIsNotAbsent(t *testing.T) {
	n := fixtureNode()
	n.GitTracked = Value{} // the zero Value is Unknown
	n.Fields = append(n.Fields, Member{Key: "doc", Value: NewUnknown("input_unparsed", Loc{})})
	cases := []struct {
		ptr         string
		want        Status
		wantUnknown []string
	}{
		{"/doc/permissions/defaultMode", StatusUnknown, []string{"/doc"}},
		{"/doc", StatusUnknown, []string{"/doc"}},
		{"/doc/*", StatusUnknown, []string{"/doc"}},
		{"/git_tracked", StatusUnknown, []string{"/git_tracked"}},
		{"/**/defaultMode", StatusUnknown, []string{"/git_tracked", "/doc"}},
		{"/env/MISSING", StatusAbsent, nil},
		{"/missing/deeper", StatusAbsent, nil},
		{"/name/x", StatusAbsent, nil},
		{"/hooks/7", StatusAbsent, nil},
		{"/hooks/01", StatusAbsent, nil},
		{"/hooks/-", StatusAbsent, nil},
		{"/name/*", StatusAbsent, nil},
	}
	for _, c := range cases {
		r := resolve(t, n, c.ptr)
		if r.Status() != c.want {
			t.Errorf("Resolve(%q) status = %v, want %v", c.ptr, r.Status(), c.want)
		}
		if !slices.Equal(r.Unknown, c.wantUnknown) {
			t.Errorf("Resolve(%q) unknown = %q, want %q", c.ptr, r.Unknown, c.wantUnknown)
		}
		if len(r.Hits) != 0 {
			t.Errorf("Resolve(%q) hits = %q, want none", c.ptr, r.Pointers())
		}
	}
	if StatusUnknown == StatusAbsent {
		t.Fatal("Unknown and absent must be different results")
	}
}

// TestResolveFoundAndUnknown: a wildcard that finds values and also crosses
// an Unknown value keeps both, and its status is Unknown (fail closed).
func TestResolveFoundAndUnknown(t *testing.T) {
	n := fixtureNode()
	n.Fields = append(n.Fields, Member{Key: "doc", Value: NewUnknown("input_unparsed", Loc{})})
	r := resolve(t, n, "/**/command")
	if r.Status() != StatusUnknown {
		t.Errorf("status = %v, want unknown", r.Status())
	}
	if len(r.Hits) != 4 || !slices.Equal(r.Unknown, []string{"/doc"}) {
		t.Errorf("hits %q, unknown %q", r.Pointers(), r.Unknown)
	}
}

func TestResolveZeroStatusIsUnknown(t *testing.T) {
	var r Resolution
	if r.Status() != StatusAbsent {
		t.Errorf("empty resolution = %v, want absent", r.Status())
	}
	var s Status
	if s != StatusUnknown {
		t.Errorf("zero Status = %v, want unknown (fail closed)", s)
	}
}

// chain nests depth maps a1..adepth and puts command at the bottom.
func chain(depth int) Value {
	v := m("command", str("deep"))
	for i := depth; i >= 1; i-- {
		v = m("a"+strings.Repeat("x", i), v)
	}
	return v
}

func TestResolveDoubleStarDepth(t *testing.T) {
	for _, c := range []struct {
		depth int
		want  Status
	}{
		{0, StatusFound},
		{1, StatusFound},
		{MaxWildcardDepth, StatusFound},
		// A subtree that the depth limit cuts off is Unknown, never absent
		// (scan-engine §3.4: a value truncated by a limit).
		{MaxWildcardDepth + 1, StatusUnknown},
		{MaxWildcardDepth + 5, StatusUnknown},
	} {
		r, err := Resolve(chain(c.depth), "/**/command")
		if err != nil {
			t.Fatal(err)
		}
		if r.Status() != c.want {
			t.Errorf("depth %d: status %v, want %v (%q)", c.depth, r.Status(), c.want, r.Pointers())
		}
	}
}

func TestResolveDoubleStarCutOffPointer(t *testing.T) {
	r, err := Resolve(chain(MaxWildcardDepth+1), "/**/command")
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for i := 1; i <= MaxWildcardDepth; i++ {
		want.WriteString("/a" + strings.Repeat("x", i))
	}
	if !slices.Equal(r.Unknown, []string{want.String()}) {
		t.Errorf("unknown = %q, want the cut-off subtree %q", r.Unknown, want.String())
	}
	// A trailing ** reports a cut-off scalar too.
	r, err = Resolve(chain(MaxWildcardDepth), "/**")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status() != StatusUnknown {
		t.Errorf("/** over depth %d: status %v, want unknown", MaxWildcardDepth+1, r.Status())
	}
}

func TestValueGetUnknownIsNotAbsent(t *testing.T) {
	mp := m("a", str("x"), "u", NewUnknown("input_unparsed", Loc{}))
	for _, c := range []struct {
		name string
		v    Value
		key  string
		want Status
	}{
		{"present", mp, "a", StatusFound},
		{"missing", mp, "b", StatusAbsent},
		{"unknown member", mp, "u", StatusUnknown},
		{"unknown map", NewUnknown("input_unparsed", Loc{}), "a", StatusUnknown},
		{"zero value", Value{}, "a", StatusUnknown},
		{"not a map", str("x"), "a", StatusAbsent},
	} {
		got, st := c.v.Get(c.key)
		if st != c.want {
			t.Errorf("%s: Get(%q) status %v, want %v", c.name, c.key, st, c.want)
		}
		if st == StatusUnknown && !got.IsUnknown() {
			t.Errorf("%s: Get returned %v with status unknown, want an Unknown value", c.name, got)
		}
		if st == StatusAbsent && got.IsUnknown() {
			t.Errorf("%s: an absent member returned an Unknown value", c.name)
		}
	}
	if got, _ := mp.Get("a"); got.String() != `"x"` {
		t.Errorf(`Get("a") = %v, want "x"`, got)
	}
}

func TestResolveDeduplicates(t *testing.T) {
	r := resolve(t, fixtureNode(), "/**/**/command")
	want := []string{"/hooks/0/command", "/hooks/1/command", "/command", "/nested/deep/command"}
	if got := r.Pointers(); !slices.Equal(got, want) {
		t.Errorf("pointers = %q, want %q", got, want)
	}
}

// TestResolveLiteralStarKeys: a member named * or ** is an ordinary member of
// a wildcard match, and a pointer cannot select it alone: * and ** in a
// pointer are always wildcards, so the literal key is never missed.
func TestResolveLiteralStarKeys(t *testing.T) {
	v := m("b", str("1"), "*", str("2"), "**", str("3"))
	for _, c := range []struct {
		ptr  string
		want []string
	}{
		{"/*", []string{"/b", "/*", "/**"}},
		{"/**", []string{"", "/b", "/*", "/**"}},
		{"/~0*", []string{}},
	} {
		r, err := Resolve(v, c.ptr)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Pointers(); !slices.Equal(got, c.want) {
			t.Errorf("Resolve(%q) pointers = %q, want %q", c.ptr, got, c.want)
		}
	}
	if got, st := v.Get("*"); st != StatusFound || got.String() != `"2"` {
		t.Errorf("Get(*) = %v, %v; want the literal member", got, st)
	}
}

func TestResolveRoot(t *testing.T) {
	r := resolve(t, fixtureNode(), "")
	if got := r.Pointers(); !slices.Equal(got, []string{""}) {
		t.Errorf("root pointers = %q", got)
	}
	if r.Hits[0].Value.Kind() != KindMap {
		t.Errorf("root kind = %v", r.Hits[0].Value.Kind())
	}
}

func TestResolveBadPointer(t *testing.T) {
	for _, p := range []string{"env", "/a~2", "/a~", strings.Repeat("/x", MaxPointerSegments+1)} {
		r, err := fixtureNode().Resolve(p)
		if err == nil {
			t.Errorf("Resolve(%.20q): no error", p)
		}
		if r.Status() != StatusUnknown || len(r.Hits) != 0 {
			t.Errorf("malformed pointer: status %v, hits %d; want unknown, no hits", r.Status(), len(r.Hits))
		}
	}
}

func TestRootProtectsCommonFields(t *testing.T) {
	for _, kind := range []string{"hook", "unit"} {
		t.Run(kind, func(t *testing.T) {
			n := fixtureNode()
			n.Kind, n.PrivacyRestricted = kind, true
			n.GitTracked = NewUnknown("input_unparsed", Loc{})
			want := n.Root()
			for _, mb := range want.Members()[:8] {
				if kind == "unit" && mb.Key == "kind" {
					continue // scan-engine §3.4 gives unit.kind a separate meaning.
				}
				n.Fields = append(n.Fields, Member{Key: mb.Key, Value: NewNull(Loc{})})
			}
			if diff := cmp.Diff(want.String(), n.Root().String()); diff != "" {
				t.Errorf("common fields were shadowed (-want +got):\n%s", diff)
			}
			if got := resolve(t, n, "/git_tracked").Status(); got != StatusUnknown {
				t.Errorf("shadowed git_tracked: %v, want unknown", got)
			}
			if got := resolve(t, n, "/privacy_restricted").Hits[0].Value; got.String() != "true" {
				t.Error("shadowed privacy_restricted")
			}
		})
	}
}

func TestRootPreservesUnitKind(t *testing.T) {
	n := Node{Kind: "unit", Fields: []Member{{Key: "kind", Value: str("repository")}}}
	got, _ := n.Root().Get("kind")
	if s, _ := got.Str(); s != "repository" {
		t.Error("unit.kind must retain its existing discovery meaning")
	}
	if len(NewIndex(n).ByKind("unit")) != 1 {
		t.Error("index must use the node kind")
	}
}

func TestIndexByKindInModelOrder(t *testing.T) {
	a := Node{Kind: "hook", File: "b.json"}
	b := Node{Kind: "mcp_server", File: "a.json"}
	c := Node{Kind: "hook", File: "a.json"}
	ix := NewIndex(a, b, c)
	if got := files(ix.ByKind("hook")); !slices.Equal(got, []string{"b.json", "a.json"}) {
		t.Errorf("hook nodes = %q", got)
	}
	if got := files(ix.ByKind("step")); len(got) != 0 {
		t.Errorf("step nodes = %q", got)
	}
	if got := files(ix.Nodes()); !slices.Equal(got, []string{"b.json", "a.json", "a.json"}) {
		t.Errorf("nodes = %q", got)
	}
	if got := ix.Kinds(); !slices.Equal(got, []string{"hook", "mcp_server"}) {
		t.Errorf("kinds = %q", got)
	}
	ix.ByKind("hook")[0].File = "changed"
	if ix.ByKind("hook")[0].File != "b.json" {
		t.Error("ByKind exposes the index's storage")
	}
}

func files(ns []Node) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.File)
	}
	return out
}

func TestValueKindsAndLocations(t *testing.T) {
	loc := Loc{Line: 3, Col: 5, Offset: 20, End: 24}
	for _, c := range []struct {
		v    Value
		kind Kind
	}{
		{NewNull(loc), KindNull},
		{NewBool(true, loc), KindBool},
		{NewInt(7, loc), KindInt},
		{NewString("x", "", loc), KindString},
		{NewList(nil, loc), KindList},
		{NewMap(nil, loc), KindMap},
		{NewUnknown("input_unparsed", loc), KindUnknown},
	} {
		if c.v.Kind() != c.kind {
			t.Errorf("kind %v, want %v", c.v.Kind(), c.kind)
		}
		if c.v.Loc() != loc {
			t.Errorf("%v: loc %+v, want %+v", c.kind, c.v.Loc(), loc)
		}
	}
	if (Value{}).Kind() != KindUnknown {
		t.Error("zero Value must be Unknown")
	}
	if _, ok := (Value{}).Str(); ok {
		t.Error("Unknown has a string")
	}
}
