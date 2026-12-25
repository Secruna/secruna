// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// pointerNode is one value of a tree with the raw segments that lead to it.
type pointerNode struct {
	segs    []string
	unknown bool
}

// preorder lists v and everything below it in document order.
func preorder(v Value, at []string) []pointerNode {
	out := []pointerNode{{segs: at, unknown: v.IsUnknown()}}
	for _, mb := range v.Members() {
		out = append(out, preorder(mb.Value, append(slices.Clone(at), mb.Key))...)
	}
	for i, it := range v.Items() {
		out = append(out, preorder(it, append(slices.Clone(at), strconv.Itoa(i)))...)
	}
	return out
}

// pointerMatches is the definition of a wildcard match, written without the
// resolver: * is one segment and ** is 0 to MaxWildcardDepth segments.
func pointerMatches(pattern, segs []string) bool {
	if len(pattern) == 0 {
		return len(segs) == 0
	}
	if pattern[0] == "**" {
		for n := range min(MaxWildcardDepth, len(segs)) + 1 {
			if pointerMatches(pattern[1:], segs[n:]) {
				return true
			}
		}
		return false
	}
	return len(segs) > 0 && (pattern[0] == "*" || pattern[0] == segs[0]) && pointerMatches(pattern[1:], segs[1:])
}

// reaches reports whether pattern, or a part of it from the start, matches
// segs: the pointer ends at that value or crosses it.
func reaches(pattern, segs []string) bool {
	for k := range len(pattern) + 1 {
		if pointerMatches(pattern[:k], segs) {
			return true
		}
	}
	return false
}

func joinPointer(segs []string) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString("/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(s))
	}
	return b.String()
}

func splitPointer(ptr string) []string {
	if ptr == "" {
		return nil
	}
	segs := strings.Split(ptr[1:], "/")
	for i, s := range segs {
		segs[i] = strings.NewReplacer("~0", "~", "~1", "/").Replace(s)
	}
	return segs
}

// TestResolveEveryShortPointer resolves every string of up to 6 characters
// over the characters that have a meaning in a pointer. A malformed one is
// refused with a fixed error and is Unknown; a well-formed one gives exactly
// the values that pointerMatches selects, in document order, and every Unknown
// value on the way.
func TestResolveEveryShortPointer(t *testing.T) {
	const alphabet, maxLen = "/*a~01", 6
	tree := m(
		"b", m("a", str("1"), "*", Value{}, "~", l(str("2"), m("a", str("3")))),
		"a", l(m("a", str("4"), "", NewNull(Loc{})), Value{}, l(str("5"))),
		"", m("", str("6"), "a", Value{}),
		"~1", str("7"),
		"/", m("0", str("8"), "~0", str("9")),
		"*", m("1", str("10"), "**", str("11")),
	)
	nodes := preorder(tree, nil)
	wellFormed := regexp.MustCompile(`^(/([^~/]|~[01])*)*$`)

	check := func(ptr string) {
		r, err := Resolve(tree, ptr)
		if !wellFormed.MatchString(ptr) {
			if !errors.Is(err, errNoSlash) && !errors.Is(err, errEscape) {
				t.Fatalf("Resolve(%q): error %v, want a malformed-pointer error", ptr, err)
			}
			if r.Status() != StatusUnknown || len(r.Hits) != 0 {
				t.Fatalf("Resolve(%q): status %v, hits %q; want unknown, none", ptr, r.Status(), r.Pointers())
			}
			return
		}
		if err != nil {
			t.Fatalf("Resolve(%q): %v", ptr, err)
		}
		pattern := splitPointer(ptr)
		var wantHits, wantUnknown []string
		for _, n := range nodes {
			switch {
			case n.unknown && reaches(pattern, n.segs):
				wantUnknown = append(wantUnknown, joinPointer(n.segs))
			case !n.unknown && pointerMatches(pattern, n.segs):
				wantHits = append(wantHits, joinPointer(n.segs))
			}
		}
		if got := r.Pointers(); !slices.Equal(got, wantHits) {
			t.Fatalf("Resolve(%q) pointers = %q, want %q", ptr, got, wantHits)
		}
		if !slices.Equal(r.Unknown, wantUnknown) {
			t.Fatalf("Resolve(%q) unknown = %q, want %q", ptr, r.Unknown, wantUnknown)
		}
	}

	check("")
	level := []string{""}
	for range maxLen {
		next := make([]string, 0, len(level)*len(alphabet))
		for _, ptr := range level {
			for _, c := range alphabet {
				next = append(next, ptr+string(c))
				check(next[len(next)-1])
			}
		}
		level = next
	}
}
