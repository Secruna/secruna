// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// MaxWildcardDepth is the most segments one ** matches (scan-engine §4.3).
// A subtree below that depth which could still match is reported as Unknown.
const MaxWildcardDepth = 16

// MaxPointerSegments is the most segments a pointer may have.
const MaxPointerSegments = 64

// Status summarises a Resolution. The zero Status is StatusUnknown.
type Status uint8

// The three results of a resolution; Unknown and absent are different.
const (
	// StatusUnknown: the pointer reached or crossed an Unknown value, or a **
	// left out a subtree at MaxWildcardDepth.
	StatusUnknown Status = iota
	// StatusAbsent: no value matched and no Unknown value was crossed.
	StatusAbsent
	// StatusFound: at least one value matched and no Unknown was crossed.
	StatusFound
)

// String returns unknown, absent or found.
func (s Status) String() string {
	switch s {
	case StatusAbsent:
		return "absent"
	case StatusFound:
		return "found"
	case StatusUnknown:
	}
	return "unknown"
}

// Hit is one resolved value with its concrete pointer.
type Hit struct {
	Pointer string
	Value   Value
}

// Resolution is the result of resolving a pointer: the values found and the
// concrete pointers of the Unknown values reached or crossed and of the
// subtrees that the ** depth limit cut off, each in
// document order and without duplicates. Unknown values are never hits.
type Resolution struct {
	Hits    []Hit
	Unknown []string
}

// Status is StatusUnknown when an Unknown value was reached or Resolve
// rejected the pointer; otherwise StatusFound or StatusAbsent.
// An empty Resolution describes no matches and has StatusAbsent.
func (r Resolution) Status() Status {
	switch {
	case len(r.Unknown) > 0:
		return StatusUnknown
	case len(r.Hits) > 0:
		return StatusFound
	}
	return StatusAbsent
}

// Pointers returns the concrete pointers of the hits.
func (r Resolution) Pointers() []string {
	out := make([]string, len(r.Hits))
	for i, h := range r.Hits {
		out[i] = h.Pointer
	}
	return out
}

var (
	errNoSlash = errors.New("model: pointer must be empty or start with /")
	errEscape  = errors.New("model: pointer has an invalid ~ escape")
	errTooLong = errors.New("model: pointer has too many segments")
)

// Resolve resolves an RFC 6901 pointer against root. The segment * matches
// any one member name or list index; ** matches 0 to MaxWildcardDepth
// segments. RFC 6901 has no escape for them, so a member whose key is itself *
// or ** is matched by the wildcard together with its siblings and cannot be
// selected alone; Value.Get reads it. The empty pointer is root itself.
// Errors never echo the pointer.
func Resolve(root Value, pointer string) (Resolution, error) {
	segs, err := parsePointer(pointer)
	if err != nil {
		return Resolution{Unknown: []string{""}}, err
	}
	r := &resolver{segs: segs, seen: map[string]bool{}}
	r.walk(root, path{}, 0, -1)
	return Resolution{Hits: hits(r.found), Unknown: pointers(r.unknown)}, nil
}

func parsePointer(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if p[0] != '/' {
		return nil, errNoSlash
	}
	segs := strings.Split(p[1:], "/")
	if len(segs) > MaxPointerSegments {
		return nil, errTooLong
	}
	for i, s := range segs {
		if !strings.Contains(s, "~") {
			continue
		}
		for j := 0; j < len(s); j++ {
			if s[j] == '~' && (j+1 == len(s) || (s[j+1] != '0' && s[j+1] != '1')) {
				return nil, errEscape
			}
		}
		segs[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return segs, nil
}

// path is a concrete position: its escaped pointer and the member or item
// index of every segment, whose lexical order is document order.
type path struct {
	ptr  string
	ords []int
}

func (p path) child(token string, ord int) path {
	esc := strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
	return path{ptr: p.ptr + "/" + esc, ords: append(slices.Clip(p.ords), ord)}
}

type result struct {
	path
	v Value
}

type resolver struct {
	segs    []string
	seen    map[string]bool
	found   []result
	unknown []result
}

// walk matches segs[i:] at v. depth is the number of further segments the
// current ** may consume, or -1 when segs[i] has not been entered yet. The
// seen set makes repeated ** linear in the size of the value.
func (r *resolver) walk(v Value, at path, i, depth int) {
	key := at.ptr + "\x00" + strconv.Itoa(i) + "\x00" + strconv.Itoa(depth)
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	if v.kind == KindUnknown {
		r.unknown = append(r.unknown, result{at, v})
		return
	}
	if i == len(r.segs) {
		r.found = append(r.found, result{at, v})
		return
	}
	switch seg := r.segs[i]; seg {
	case "**":
		if depth < 0 {
			depth = MaxWildcardDepth
		}
		r.walk(v, at, i+1, -1)
		if depth > 0 {
			eachChild(v, at, func(c Value, cp path) { r.walk(c, cp, i, depth-1) })
		} else if r.cutOff(v, i) {
			// A value truncated by a limit is Unknown (scan-engine §3.4).
			r.unknown = append(r.unknown, result{at, v})
		}
	case "*":
		eachChild(v, at, func(c Value, cp path) { r.walk(c, cp, i+1, -1) })
	default:
		switch v.kind {
		case KindMap:
			if j, ok := v.keys[seg]; ok {
				r.walk(v.members[j].Value, at.child(seg, j), i+1, -1)
			}
		case KindList:
			if j, ok := listIndex(seg, len(v.items)); ok {
				r.walk(v.items[j], at.child(seg, j), i+1, -1)
			}
		case KindUnknown, KindNull, KindBool, KindInt, KindString: // no children: absent
		}
	}
}

// cutOff reports whether the ** at segs[i], having used its whole depth at
// v, leaves out a child that could still match: any child when ** is the
// last segment, otherwise an Unknown child or a non-empty map or list.
func (r *resolver) cutOff(v Value, i int) bool {
	last := i+1 == len(r.segs)
	found := false
	eachChild(v, path{}, func(c Value, _ path) {
		found = found || last || c.kind == KindUnknown || ((c.kind == KindMap || c.kind == KindList) && c.Len() > 0)
	})
	return found
}

func eachChild(v Value, at path, f func(Value, path)) {
	for j, mb := range v.members {
		f(mb.Value, at.child(mb.Key, j))
	}
	for j, it := range v.items {
		f(it, at.child(strconv.Itoa(j), j))
	}
}

// listIndex parses an RFC 6901 array index: decimal, no leading zero.
func listIndex(s string, n int) (int, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	j, err := strconv.Atoi(s)
	return j, err == nil && j < n
}

// sortDedup orders results by document order and drops repeated pointers.
func sortDedup(rs []result) []result {
	slices.SortStableFunc(rs, func(a, b result) int { return slices.Compare(a.ords, b.ords) })
	return slices.CompactFunc(rs, func(a, b result) bool { return a.ptr == b.ptr })
}

func hits(rs []result) []Hit {
	var out []Hit
	for _, x := range sortDedup(rs) {
		out = append(out, Hit{Pointer: x.ptr, Value: x.v})
	}
	return out
}

func pointers(rs []result) []string {
	var out []string
	for _, x := range sortDedup(rs) {
		out = append(out, x.ptr)
	}
	return out
}
