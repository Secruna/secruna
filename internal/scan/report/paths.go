// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PathMap holds the host roots from which logical paths are made
// (scan-engine §5.3). Every root is an absolute path. A root with a drive
// letter is a Windows path: it is matched without regard to case, and "\"
// and "/" are one separator. The host roots themselves appear only in
// run.roots, units[].root and run.host.
type PathMap struct {
	Home  string     // home directory; "" when unknown
	Units []UnitRoot // roots of the repository units
	Vars  []VarRoot  // relocated configuration roots (scan-engine §2.4)
	// System are the fixed absolute system paths of scan-engine §2.2, shown
	// as they are, with "/" separators. A segment may hold "*", and a
	// segment "**" stands for any directories; a trailing "/" lists a
	// directory and everything below it.
	System []string
	// KeepProject keeps the text of project files as committed: it is the
	// same on every machine, while a replaced root would depend on the home
	// directory of the run (scan-engine §5.7). Paths, and the text of user,
	// local and managed files, are still made logical. The final check for a
	// host root anywhere in the result does not apply then.
	KeepProject bool
}

// UnitRoot is the root directory of a repository unit.
type UnitRoot struct{ ID, Root string }

// VarRoot is a configuration root relocated by an environment variable,
// e.g. CODEX_HOME.
type VarRoot struct{ Var, Root string }

// hostRoot is one host root and the logical form that replaces it. abs has
// "/" separators and no trailing one, so it is "" for "/" and "C:" for `C:\`.
type hostRoot struct {
	abs, logical string
	windows      bool
}

// volume reports whether r is the root of a volume. Every absolute path is
// below one, so it says nothing about a path in free text.
func (r hostRoot) volume() bool { return r.abs == "" || r.windows && len(r.abs) == 2 }

// hostRoots are the host roots of a run, longest first, so that the most
// specific root wins.
type hostRoots []hostRoot

func (m PathMap) roots() hostRoots {
	var out hostRoots

	add := func(abs, logical string) {
		windows := isDrive(abs)
		if !windows && !strings.HasPrefix(abs, "/") && !strings.HasPrefix(abs, `\\`) {
			return // unknown or relative: no host root
		}

		if windows {
			abs = strings.ReplaceAll(abs, `\`, "/")
		}

		out = append(out, hostRoot{strings.TrimRight(abs, "/"), logical, windows})
	}
	for _, u := range m.Units {
		add(u.Root, ".")
	}

	for _, v := range m.Vars {
		add(v.Root, "$"+v.Var)
	}

	add(m.Home, "~")
	slices.SortStableFunc(out, func(a, b hostRoot) int { return cmp.Compare(len(b.abs), len(a.abs)) })

	return out
}

func isDrive(p string) bool { return len(p) >= 2 && p[1] == ':' }

// Logical returns the output form of p: unit-relative inside a unit, the
// variable form under a relocated root, ~/… under the home directory, a
// listed system path as it is. A path that is already logical keeps its
// form without a leading "./". Any other absolute path, and the empty
// path, is an error wrapping ErrInvalid; its text never carries p.
func (m PathMap) Logical(p string) (string, error) {
	if strings.HasPrefix(p, `\`) {
		return "", fmt.Errorf("%w: rooted Windows path without a drive", ErrInvalid)
	}
	if !strings.HasPrefix(p, "/") {
		p = strings.ReplaceAll(p, `\`, "/")
	}

	if p == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalid)
	}

	if !strings.HasPrefix(p, "/") && !isDrive(p) {
		if slices.Contains(strings.Split(p, "/"), "..") {
			return "", fmt.Errorf("%w: parent traversal in logical path", ErrInvalid)
		}

		return path.Clean(p), nil
	}

	clean := path.Clean(p)
	system := m.isSystem(clean)

	for _, r := range m.roots() {
		// A system path is below the root of its volume, but not a path of
		// the home directory or unit that is that root.
		if system && r.volume() {
			continue
		}

		if rest, ok := r.below(clean); ok {
			switch {
			case rest == "":
				return r.logical, nil
			case r.logical == ".":
				return rest, nil
			}

			return r.logical + "/" + rest, nil
		}
	}

	if system {
		return clean, nil
	}

	return "", fmt.Errorf("%w: absolute path outside every unit and known root", ErrInvalid)
}

// isSystem reports whether the clean absolute path p is a listed system path
// or a directory on the way to one.
func (m PathMap) isSystem(p string) bool {
	if p == "/" {
		return false
	}

	fold := func(s string) string { return s }
	if isDrive(p) {
		fold = strings.ToLower
	}

	segments := strings.Split(fold(p), "/")

	return slices.ContainsFunc(m.System, func(s string) bool {
		pattern := strings.Split(fold(s), "/")
		if strings.HasSuffix(s, "/") {
			pattern[len(pattern)-1] = "**" // a directory: everything below it
		}

		return matchSystem(pattern, segments)
	})
}

// matchSystem matches the segments of a path against those of a pattern. A
// path that ends before the pattern does is a directory on the way.
func matchSystem(pattern, p []string) bool {
	switch {
	case len(p) == 0:
		return true
	case len(pattern) == 0:
		return false
	case pattern[0] == "**":
		return matchSystem(pattern[1:], p) || matchSystem(pattern, p[1:])
	}

	ok, err := path.Match(pattern[0], p[0])

	return err == nil && ok && matchSystem(pattern[1:], p[1:])
}

// match returns the end of the root in s when it starts at i, else -1.
func (r hostRoot) match(s string, i int) int {
	if !r.windows {
		if !strings.HasPrefix(s[i:], r.abs) {
			return -1
		}

		return i + len(r.abs)
	}

	for _, want := range r.abs {
		got, n := utf8.DecodeRuneInString(s[i:])
		same := got == want || want == '/' && got == '\\' ||
			(got < utf8.RuneSelf) == (want < utf8.RuneSelf) && unicode.ToUpper(got) == unicode.ToUpper(want)

		if n == 0 || !same {
			return -1
		}

		i += n
	}

	return i
}

// next returns the first occurrence of the root in s at or after from.
func (r hostRoot) next(s string, from int) (start, end int) {
	if !r.windows {
		if i := strings.Index(s[from:], r.abs); i >= 0 {
			return from + i, from + i + len(r.abs)
		}

		return -1, -1
	}

	for i := from; i+1 < len(s); i++ {
		if s[i+1] != ':' {
			continue
		}

		if end := r.match(s, i); end >= 0 {
			return i, end
		}
	}

	return -1, -1
}

// below returns the part of the clean path p after the root and whether p is
// the root or below it.
func (r hostRoot) below(p string) (string, bool) {
	end := r.match(p, 0)
	if end < 0 || end < len(p) && p[end] != '/' {
		return "", false
	}

	return strings.TrimPrefix(p[end:], "/"), true
}

// scrub replaces every host root in free text by its logical form.
func (m PathMap) scrub(s string) string { return m.roots().scrub(s) }

func (rs hostRoots) scrub(s string) string {
	for _, r := range rs {
		if !r.volume() {
			s = r.replace(s)
		}
	}

	return s
}

// scrubKey is scrub for the key of a location (a JSON pointer).
func (m PathMap) scrubKey(key string) string { return m.roots().scrubKey(key) }

// escapePointer writes s as one JSON pointer segment.
func escapePointer(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

// scrubKey is scrub for a key: in a JSON pointer a host path is one segment
// with "/" written as "~1", and "/" separates segments.
func (rs hostRoots) scrubKey(key string) string {
	if !strings.HasPrefix(key, "/") {
		return rs.scrub(key)
	}

	segments := strings.Split(key, "/")
	for i, seg := range segments {
		plain := strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		if out := rs.scrub(plain); out != plain {
			segments[i] = strings.ReplaceAll(strings.ReplaceAll(out, "~", "~0"), "/", "~1")
		}
	}

	return strings.Join(segments, "/")
}

// scrubMember is scrub for the string s of the JSON object member name.
func (rs hostRoots) scrubMember(name, s string) string {
	if name == "key" {
		return rs.scrubKey(s)
	}

	return rs.scrub(s)
}

// replace changes only complete occurrences of the root. Another path that
// contains the same characters (/a/homeless and /b/a/home for /a/home) names
// no host root and stays as it is.
func (r hostRoot) replace(s string) string {
	var out strings.Builder

	written := 0

	for offset := 0; offset < len(s); {
		start, end := r.next(s, offset)
		if start < 0 {
			break
		}

		if pathStarts(s[:start]) && pathEnds(s[end:]) {
			out.WriteString(s[written:start])
			out.WriteString(r.logical)
			written = end
		}

		offset = end
	}

	out.WriteString(s[written:])

	return out.String()
}

// pathStarts reports whether an absolute path can start after before: not in
// the middle of a longer path, a pattern or a URL other than file:. A path
// joined to a one-letter option (-I/usr/include) starts there.
func pathStarts(before string) bool {
	trimmed := strings.TrimRight(before, "/")
	if trimmed == "" {
		return true
	}

	if len(trimmed) < len(before) && strings.HasSuffix(trimmed, ":") {
		return strings.HasSuffix(strings.ToLower(trimmed), "file:")
	}

	last, size := utf8.DecodeLastRuneInString(trimmed)
	if !inPath(last) {
		return true
	}

	option, ok := strings.CutSuffix(trimmed[:len(trimmed)-size], "-")
	if !ok || !unicode.IsLetter(last) {
		return false
	}

	prev, _ := utf8.DecodeLastRuneInString(option)

	return option == "" || !inPath(prev) && prev != '/'
}

// inPath reports whether c before a "/" belongs to the same path.
func inPath(c rune) bool {
	return unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("_.-~$%+*?)}", c)
}

// pathEnds reports whether the name before after is complete there. In doubt
// it is, so that the root is hidden.
func pathEnds(after string) bool {
	c, _ := utf8.DecodeRuneInString(strings.TrimLeft(after, "."))

	return after == "" || !unicode.IsLetter(c) && !unicode.IsDigit(c) && c != '_' && c != '-'
}

// leaks reports whether a host root is left in a decoded string of data
// (object keys included), so that JSON escaping cannot hide one. Invalid JSON
// also fails closed.
func (m PathMap) leaks(data []byte) bool {
	roots, leaked := m.roots(), false
	_, err := rewriteJSONStrings(data, func(name, s string) string {
		leaked = leaked || roots.scrubMember(name, s) != s
		// A root written as one JSON pointer segment ("/" as "~1") inside
		// any other string.
		for _, r := range roots {
			leaked = leaked || !r.volume() && strings.Contains(s, escapePointer(r.abs))
		}

		return s
	})

	return leaked || err != nil
}

// rewriteJSONStrings changes only string tokens; rewrite gets each string with
// the name of the object member it is the value of ("" for an object key and a
// list item). Keeping the other bytes intact preserves number precision and
// avoids changing the shape of evidence objects.
func rewriteJSONStrings(data []byte, rewrite func(name, s string) string) ([]byte, error) {
	if !json.Valid(data) {
		return nil, fmt.Errorf("%w: invalid JSON while checking paths", ErrInvalid)
	}

	// open holds the containers around the token; name is the member whose
	// value comes next in the innermost one.
	type container struct {
		object, value bool
		name          string
	}

	open := []container{{}}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out bytes.Buffer
	var previous, written int64
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			out.Write(data[written:])
			return out.Bytes(), nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: invalid JSON while checking paths", ErrInvalid)
		}

		end := dec.InputOffset()
		in := &open[len(open)-1]
		s, isString := token.(string)
		isKey, name := in.object && !in.value, ""
		if !isKey {
			name = in.name
		}

		if isString {
			if replacement := rewrite(name, s); replacement != s {
				// The decoder offset before a string may precede a comma or
				// colon. The first quote starts this token's JSON literal.
				start := previous + int64(bytes.IndexByte(data[previous:end], '"'))
				out.Write(data[written:start])
				encoded, _ := json.Marshal(replacement)
				out.Write(encoded)
				written = end
			}
		}
		previous = end

		switch delim, _ := token.(json.Delim); {
		case delim == '}' || delim == ']':
			open = open[:len(open)-1]
			continue
		case isKey:
			in.value, in.name = true, s
			continue
		case delim == '{' || delim == '[':
			in.value, in.name = false, ""
			open = append(open, container{object: delim == '{'})
			continue
		}

		in.value, in.name = false, ""
	}
}
