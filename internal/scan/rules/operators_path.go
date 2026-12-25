// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"path"
	"slices"
	"strings"
)

// The operators on paths (scan-engine §4.4). They read the text of the
// value only and never the file system (TestOperatorsImportNoResolverOrFileSystem).

// The path classes of path_class.
const (
	pathInsideUnit     = "inside_unit"
	pathOutsideUnit    = "outside_unit"
	pathHome           = "home"
	pathRoot           = "root"
	pathCredentialsDir = "credentials_dir"
	pathSystem         = "system"
)

// globTest is glob: a path string that matches any of the doublestar
// patterns: ** is any number of segments, *, ? and […] match within one
// segment, and [!…] negates a class as [^…] does. Backslashes in the value
// are separators. A malformed pattern, and one with {…} alternatives, which
// this operator does not support, is a malformed operand. A string longer
// than MaxMatchInput is U.
func globTest(raw Raw) (opTest, bool, bool) {
	patterns, ok := stringsOperand(raw, false)
	for i, p := range patterns {
		var good bool
		if patterns[i], good = globPattern(p); !good {
			ok = false
		}
	}
	return textTest(func(s string) verdict {
		if len(s) > MaxMatchInput {
			return verdict{reason: reasonLimit}
		}
		s = strings.ReplaceAll(s, `\`, "/")
		return is(slices.ContainsFunc(patterns, func(p string) bool { return globMatch(p, s) }))
	}), false, ok
}

// globPattern rewrites the doublestar class negation [! to the [^ of
// path.Match and reports whether every segment is well formed and the
// pattern has no unescaped brace. Inside an open class [ and ! are literals.
func globPattern(p string) (string, bool) {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(p); i++ {
		switch {
		case p[i] == '\\' && i+1 < len(p):
			b.WriteString(p[i : i+2])
			i++
			continue
		case p[i] == '{' || p[i] == '}':
			return p, false
		case p[i] == '[' && !inClass:
			inClass = true
			if i+1 < len(p) && p[i+1] == '!' {
				b.WriteString("[^")
				i++
				continue
			}
		case p[i] == ']':
			inClass = false
		}
		b.WriteByte(p[i])
	}
	for _, seg := range strings.Split(b.String(), "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return p, false
		}
	}
	return b.String(), true
}

// globMatch matches name against a doublestar pattern, segment by segment,
// in time proportional to the product of the segment counts.
func globMatch(pattern, name string) bool {
	ps, ns := strings.Split(pattern, "/"), strings.Split(name, "/")
	next := make([]bool, len(ns)+1) // next[j]: ps[i+1:] matches ns[j:]
	next[len(ns)] = true
	for i := len(ps) - 1; i >= 0; i-- {
		cur := make([]bool, len(ns)+1)
		for j := len(ns); j >= 0; j-- {
			switch {
			case ps[i] == "**":
				cur[j] = next[j] || (j < len(ns) && cur[j+1])
			case j < len(ns):
				m, _ := path.Match(ps[i], ns[j]) // the segments were checked when the operand was read
				cur[j] = m && next[j+1]
			}
		}
		next = cur
	}
	return next[0]
}

// pathClassTest is path_class: a path string whose class is in the list.
// Whether an absolute path, a path in the home directory or a relative path
// that climbs out with .. is inside the unit depends on where the unit is,
// which the operator does not know: inside_unit and outside_unit are U for
// such a path. A path that starts with a variable other than the home
// directory is U for every class.
func pathClassTest(raw Raw) (opTest, bool, bool) {
	want, ok := enumOperand(raw, pathInsideUnit, pathOutsideUnit, pathHome, pathRoot, pathCredentialsDir, pathSystem)
	side := slices.Contains(want, pathInsideUnit) || slices.Contains(want, pathOutsideUnit)
	return textTest(func(s string) verdict {
		classes, sideKnown, parsed := pathClasses(s)
		switch {
		case !parsed:
			return unsupported()
		case slices.ContainsFunc(want, func(c string) bool { return slices.Contains(classes, c) }):
			return verdict{tri: True}
		case side && !sideKnown:
			return unsupported()
		}
		return verdict{tri: False}
	}), false, ok
}

// pathClasses returns the classes of a path, whether it is known to be
// inside or outside the unit, and whether it could be read at all.
func pathClasses(s string) (classes []string, sideKnown, parsed bool) {
	p := strings.ReplaceAll(s, `\`, "/")
	for _, h := range []string{"~", "$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE", "%HOME%"} {
		if p == h || strings.HasPrefix(p, h+"/") {
			classes, sideKnown = underHome(p[len(h):])
			return classes, sideKnown, true
		}
	}
	switch {
	case p == "":
		return nil, true, true
	case strings.HasPrefix(p, "~") || strings.ContainsAny(p, "$%"):
		return nil, false, false // another user's home, or a variable
	case len(p) >= 2 && p[1] == ':' && (len(p) == 2 || p[2] == '/') && validScheme(p[:1]): // a drive letter
		return absolute(strings.Split(asciiLower(path.Clean("/" + p[2:]))[1:], "/"), true)
	case strings.HasPrefix(p, "/"):
		return absolute(strings.Split(path.Clean(p)[1:], "/"), false)
	}
	if c := path.Clean(p); c == ".." || strings.HasPrefix(c, "../") {
		return nil, false, true
	}
	return []string{pathInsideUnit}, true, true
}

// absolute classifies the segments of a cleaned absolute path; drive is set
// for a Windows drive path, whose segments are lower case.
func absolute(segs []string, drive bool) (classes []string, sideKnown, parsed bool) {
	switch {
	case segs[0] == "":
		return []string{pathRoot, pathOutsideUnit}, true, true
	case !drive && segs[0] == "root":
		classes, sideKnown = underHome(strings.Join(segs[1:], "/"))
		return classes, sideKnown, true
	case len(segs) >= 2 && (!drive && segs[0] == "home" || drive && segs[0] == "users" || !drive && segs[0] == "Users"):
		classes, sideKnown = underHome(strings.Join(segs[2:], "/"))
		return classes, sideKnown, true
	case drive && slices.Contains([]string{"windows", "program files", "program files (x86)", "programdata"}, segs[0]),
		!drive && slices.Contains([]string{"etc", "usr", "bin", "sbin", "lib", "lib64", "boot", "dev", "proc", "sys", "var", "System", "Library", "private"}, segs[0]):
		return []string{pathSystem}, false, true
	}
	return nil, false, true
}

// underHome classifies a path relative to a home directory: the home
// itself, a credential directory (data list credential_dirs) or below it,
// or another place in the home directory. The comparison ignores ASCII case,
// as the file systems of macOS and Windows do.
func underHome(rest string) (classes []string, sideKnown bool) {
	c := asciiLower(path.Clean("/" + rest))
	if c == "/" {
		return []string{pathHome, pathOutsideUnit}, true
	}
	for _, d := range BuiltinListValues("credential_dirs") {
		d = asciiLower(strings.TrimPrefix(d, "~/"))
		if c == "/"+d || strings.HasPrefix(c, "/"+d+"/") {
			return []string{pathCredentialsDir, pathOutsideUnit}, true
		}
	}
	return nil, false
}
