// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"path"
	"strings"
	"unicode"
)

// MaxCodeownersBytes is GitHub's size limit of a CODEOWNERS file: a larger
// file is not loaded, so ownership is Unknown.
const MaxCodeownersBytes = 3 << 20

// MaxCodeownersSegments bounds the pattern segments of all valid lines
// together. A larger file is refused (ownership Unknown), so that one Owned
// call costs at most this many segment steps per path segment.
const MaxCodeownersSegments = 1 << 16

// maxCodeownersSegments bounds the segments of one pattern; a longer pattern
// is an invalid line.
const maxCodeownersSegments = 64

// Codeowners is a parsed CODEOWNERS file (scan-engine §3.4, assumption
// A-10): the valid lines in file order.
type Codeowners struct {
	rules []coRule
}

// coRule is one valid line. segs is the pattern split at "/", with a leading
// "**" for a pattern that is not anchored.
type coRule struct {
	segs []string
	// dirOnly: the pattern ended in "/", so it matches directories only.
	dirOnly bool
	// exact: the pattern ended in the segment "*" without a "/" after it,
	// which matches files directly inside and not deeper (GitHub's "docs/*"
	// example).
	exact bool
	owned bool
}

// ReadCodeowners parses a CODEOWNERS file with GitHub's semantics. Lines
// GitHub treats as invalid (negation, character ranges, an escaped leading
// "#", an owner that validOwner refuses) are skipped, as GitHub skips them. A
// file over MaxCodeownersBytes, or whose valid lines together have more than
// MaxCodeownersSegments pattern segments, yields nil and false.
func ReadCodeowners(data []byte) (*Codeowners, bool) {
	if len(data) > MaxCodeownersBytes {
		return nil, false
	}
	c := &Codeowners{}
	total := 0
	for _, line := range strings.Split(string(data), "\n") {
		if r, ok := codeownersLine(strings.TrimLeftFunc(line, unicode.IsSpace)); ok {
			if total += len(r.segs); total > MaxCodeownersSegments {
				return nil, false
			}
			c.rules = append(c.rules, r)
		}
	}
	return c, true
}

// validOwner reports whether o has the form @name, @org/team or
// name@domain: exactly one "@", every part non-empty, at most one "/" and
// only in a team, and no character GitHub does not allow in that part. So
// "@alice," and "@<team>" are not owners.
func validOwner(o string) bool {
	local, rest, ok := strings.Cut(o, "@")
	if !ok {
		return false
	}
	if local != "" {
		return onlyChars(local, "!#$%&'*+-=?^_`{|}~.") && onlyChars(rest, "-.")
	}
	org, team, isTeam := strings.Cut(rest, "/")
	return onlyChars(org, "-_") && (!isTeam || onlyChars(team, "-_"))
}

// onlyChars reports whether s is not empty and holds only ASCII letters,
// digits and the characters of extra.
func onlyChars(s, extra string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune(extra, r)
	}) < 0
}

// patternEnd returns the end of the pattern at the start of line: the first
// white space that no backslash escapes. The backslashes stay in the pattern,
// where path.Match reads them.
func patternEnd(line string) int {
	escaped := false
	for i, r := range line {
		if !escaped && unicode.IsSpace(r) {
			return i
		}
		escaped = !escaped && r == '\\'
	}
	return len(line)
}

// codeownersLine parses one line without its leading white space.
func codeownersLine(line string) (coRule, bool) {
	if line == "" || strings.HasPrefix(line, "#") {
		return coRule{}, false
	}
	end := patternEnd(line)
	pat, owners := line[:end], strings.Fields(line[end:])
	for i, o := range owners {
		if strings.HasPrefix(o, "#") {
			owners = owners[:i]
			break
		}
		if !validOwner(o) {
			return coRule{}, false
		}
	}
	if strings.HasPrefix(pat, "!") || strings.HasPrefix(pat, `\#`) || strings.ContainsAny(pat, "[]") {
		return coRule{}, false
	}
	r := coRule{owned: len(owners) > 0, dirOnly: strings.HasSuffix(pat, "/")}
	pat = strings.TrimSuffix(pat, "/")
	anchored := strings.Contains(pat, "/")
	pat = strings.TrimPrefix(pat, "/")
	if pat == "" {
		return coRule{}, false
	}
	r.segs = strings.Split(pat, "/")
	if !anchored {
		r.segs = append([]string{"**"}, r.segs...)
	}
	if len(r.segs) > maxCodeownersSegments {
		return coRule{}, false
	}
	last := len(r.segs) - 1
	r.exact = r.segs[last] == "*" && !r.dirOnly
	if r.segs[last] == "**" {
		// A trailing "**" matches everything inside a directory, not the
		// directory itself: a "*" that is not exact.
		r.segs[last] = "*"
	}
	return r, true
}

// Owned reports whether the last line that matches the unit-relative path p
// has at least one owner. A path no line matches is not owned. It takes at
// most MaxCodeownersSegments x (segments of p + 1) steps and two
// allocations.
func (c *Codeowners) Owned(p string) bool {
	parts := strings.Split(p, "/")
	m := segMatcher{ok: make([]bool, len(parts)+1), next: make([]bool, len(parts)+1)}
	for i := len(c.rules) - 1; i >= 0; i-- {
		if c.rules[i].matches(&m, parts) {
			return c.rules[i].owned
		}
	}
	return false
}

// matches applies the pattern to the path and, unless exact, to every
// directory above it: a pattern that matches a directory owns its content.
// One run of the matcher answers for every prefix of the path at once.
func (r coRule) matches(m *segMatcher, parts []string) bool {
	ok := m.run(r.segs, parts)
	if r.exact {
		return ok[len(parts)]
	}
	last := len(parts)
	if r.dirOnly {
		last--
	}
	for k := 1; k <= last; k++ {
		if ok[k] {
			return true
		}
	}
	return false
}

// segMatcher holds the two rows of the dynamic programme, reused for every
// rule, so that matching allocates nothing per rule or segment.
type segMatcher struct {
	ok, next []bool
}

// run matches pattern segments against path segments; "**" spans zero or
// more segments. In the returned row, ok[j] is true when the whole pattern
// matches parts[:j]; the row is valid until the next call. It takes
// len(pat) x (len(parts)+1) steps, so a pattern with many "**" stays
// polynomial.
func (m *segMatcher) run(pat, parts []string) []bool {
	ok, next := m.ok, m.next
	clear(ok)
	ok[0] = true
	for _, seg := range pat {
		for j := range next {
			next[j] = false
			if seg == "**" {
				next[j] = ok[j] || (j > 0 && next[j-1])
				continue
			}
			if j > 0 && ok[j-1] {
				mt, err := path.Match(seg, parts[j-1])
				next[j] = err == nil && mt
			}
		}
		ok, next = next, ok
	}
	m.ok, m.next = ok, next
	return ok
}
