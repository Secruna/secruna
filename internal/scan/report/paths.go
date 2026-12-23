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
)

// PathMap holds the host roots from which logical paths are made
// (scan-engine §5.3). Every root is an absolute path with "/"
// separators. The host roots themselves appear only in run.roots,
// units[].root and run.host.
type PathMap struct {
	Home   string     // home directory; "" when unknown
	Units  []UnitRoot // roots of the repository units
	Vars   []VarRoot  // relocated configuration roots (scan-engine §2.4)
	System []string   // fixed absolute system paths of scan-engine §2.2, shown as they are; a trailing "/" lists a directory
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

// root is one host root and the logical form that replaces it.
type root struct{ abs, logical string }

// roots returns the host roots, longest first, so that the most specific
// root wins. Roots shorter than two characters ("/", "") are ignored.
func (m PathMap) roots() []root {
	var out []root

	add := func(abs, logical string) {
		if abs = strings.TrimSuffix(abs, "/"); len(abs) > 1 {
			out = append(out, root{abs, logical})
		}
	}
	for _, u := range m.Units {
		add(u.Root, ".")
	}

	for _, v := range m.Vars {
		add(v.Root, "$"+v.Var)
	}

	add(m.Home, "~")
	slices.SortStableFunc(out, func(a, b root) int { return cmp.Compare(len(b.abs), len(a.abs)) })

	return out
}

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

	if !strings.HasPrefix(p, "/") && (len(p) < 2 || p[1] != ':') {
		if slices.Contains(strings.Split(p, "/"), "..") {
			return "", fmt.Errorf("%w: parent traversal in logical path", ErrInvalid)
		}

		return path.Clean(p), nil
	}

	clean := path.Clean(p)
	for _, r := range m.roots() {
		if clean == r.abs {
			return r.logical, nil
		}

		if rest, ok := strings.CutPrefix(clean, r.abs+"/"); ok {
			if r.logical == "." {
				return rest, nil
			}

			return r.logical + "/" + rest, nil
		}
	}

	for _, s := range m.System {
		if dir, ok := strings.CutSuffix(s, "/"); clean == s || ok && (clean == dir || strings.HasPrefix(clean, s)) {
			return clean, nil
		}
	}

	return "", fmt.Errorf("%w: absolute path outside every unit and known root", ErrInvalid)
}

// scrub replaces every host root in free text by its logical form.
func (m PathMap) scrub(s string) string {
	for _, r := range m.roots() {
		s = replaceRoot(s, r.abs, r.logical)
		if len(r.abs) > 2 && r.abs[1] == ':' {
			s = replaceRoot(s, strings.ReplaceAll(r.abs, "/", `\`), r.logical)
		}
	}

	return s
}

// escapePointer writes s as one JSON pointer segment.
func escapePointer(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

// unescapePointer returns the member name of a JSON pointer segment.
func unescapePointer(s string) string { return strings.NewReplacer("~1", "/", "~0", "~").Replace(s) }

// scrubKey is scrub for the key of a location: in a JSON pointer a root is
// replaced inside one segment, where "/" is written "~1".
func (m PathMap) scrubKey(key string) string {
	if !strings.HasPrefix(key, "/") {
		return m.scrub(key)
	}
	segs := strings.Split(key, "/")
	for i, seg := range segs {
		name := unescapePointer(seg)
		if s := m.scrub(name); s != name {
			segs[i] = escapePointer(s)
		}
	}

	return strings.Join(segs, "/")
}

// replaceRoot changes only complete root occurrences. Prefix collisions stay
// intact so the final leak check refuses them instead of corrupting the text.
func replaceRoot(s, abs, logical string) string {
	var out strings.Builder
	written := 0
	for offset := 0; offset < len(s); {
		i := strings.Index(s[offset:], abs)
		if i < 0 {
			break
		}
		i += offset
		end := i + len(abs)
		left := i == 0 || strings.ContainsRune(" \t\r\n\"'`=([{:,;", rune(s[i-1]))
		right := end == len(s) || strings.ContainsRune("/\\ \t\r\n\"'`)]}:,;", rune(s[end]))
		if left && right {
			out.WriteString(s[written:i])
			out.WriteString(logical)
			written = end
		}
		offset = end
	}
	out.WriteString(s[written:])
	return out.String()
}

// leaks checks decoded JSON strings (including object keys), so neither JSON
// nor JSON pointer escaping can hide a host root. Invalid JSON also fails closed.
func (m PathMap) leaks(data []byte) bool {
	leaked := false
	_, err := rewriteJSONStrings(data, func(s string) string {
		for _, r := range m.roots() {
			leaked = leaked || strings.Contains(s, r.abs) || strings.Contains(s, escapePointer(r.abs))
			if len(r.abs) > 2 && r.abs[1] == ':' {
				leaked = leaked || strings.Contains(s, strings.ReplaceAll(r.abs, "/", `\`))
			}
		}
		return s
	})

	return leaked || err != nil
}

// rewriteJSONStrings changes only string tokens. Keeping the other bytes intact
// preserves number precision and avoids changing the shape of evidence objects.
func rewriteJSONStrings(data []byte, rewrite func(string) string) ([]byte, error) {
	if !json.Valid(data) {
		return nil, fmt.Errorf("%w: invalid JSON while checking paths", ErrInvalid)
	}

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
		if s, ok := token.(string); ok {
			if replacement := rewrite(s); replacement != s {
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
	}
}
