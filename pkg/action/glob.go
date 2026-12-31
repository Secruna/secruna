// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
)

// Limits of a glob. A glob beyond them is refused.
const (
	// MaxGlobBytes is the longest glob, in bytes.
	MaxGlobBytes = 4 << 10
	// maxGlobAlternatives is the number of globs that the "{a,b}" groups of one glob may
	// multiply out to.
	maxGlobAlternatives = 64
)

// ErrBadGlob is the error of a glob that is refused at load. The error text never holds the
// glob.
var ErrBadGlob = errors.New("invalid glob")

func badGlob(reason string) error { return fmt.Errorf("%w: %s", ErrBadGlob, reason) }

// Glob is a validated and normalised glob of the dialect of guard-classification §4.5:
// "*" matches any characters except "/", "?" one character except "/", "**" as a whole
// segment zero or more segments, "[class]" and "[^class]" one character, "{a,b}" either
// alternative, and "\" takes the next character as it is. A hidden file is matched like any
// other. The zero value and nil match nothing.
//
// Interim engine: the dialect runs on the standard library (path.Match for one segment) until
// github.com/bmatcuk/doublestar/v4 can be added. The swap is confined to globSeg.matches, the
// segment validation in globSegments and expandBraces; CompileGlob and Match stay.
type Glob struct {
	// alts holds one segment list per alternative; the glob matches when one of them does.
	alts [][]globSeg
}

// globSeg is one segment of a glob: text that is compared as it is (the root, the home
// directory, a scope root), "**", or a pattern for exactly one path segment.
type globSeg struct {
	text    string
	literal bool
	any     bool
}

func (s globSeg) matches(name string) bool {
	if s.literal {
		return s.text == name
	}

	ok, err := path.Match(s.text, name)

	return ok && err == nil
}

// CompileGlob validates a glob and normalises it by guard-classification §4.2 steps 1, 2,
// 5, 6, 7 and 9, so that it can be matched against the output of NormalisePath for the same
// ctx.OS: backslashes become slashes on Windows (where a glob therefore has no escape), a
// leading "~" is the home directory of ctx, a drive letter is lowered, the segments are
// cleaned, and the glob is case-folded on macOS and Windows. The glob, and each alternative
// of one that begins with "{", must be absolute or begin with "~" or "**". Nothing else is
// expanded: "$" is refused, as is "%" on Windows. The home directory is resolved like a path
// and inserted as text, never as a pattern.
func CompileGlob(pattern string, ctx PathContext) (*Glob, error) {
	return compileGlob(pattern, ctx, ctx.Lookups.host())
}

// realFS is the file system of this process, the one NormalisePath consults.
func realFS() hostFS { return hostFS{os: runtime.GOOS, lstat: osLstat, readlink: os.Readlink} }

func compileGlob(pattern string, ctx PathContext, host hostFS) (*Glob, error) {
	windows := ctx.OS == goosWindows

	if ctx.OS != goosLinux && ctx.OS != goosDarwin && !windows {
		return nil, badGlob("unknown operating system")
	}

	if pattern == "" {
		return nil, badGlob("empty")
	}
	if windows && strings.Contains(pattern, "%") {
		return nil, badGlob("percent variable syntax on Windows")
	}

	// Step 1, on the whole glob: it takes the escapes away.
	pattern, unc := slashed(pattern, windows)

	alts, err := globAlternatives(pattern, ctx.OS != goosLinux)
	if err != nil {
		return nil, err
	}

	g := &Glob{alts: make([][]globSeg, 0, len(alts))}

	for _, alt := range alts {
		segs, err := rootedSegments(alt, windows || unc, ctx, host)
		if err != nil {
			return nil, err
		}

		g.alts = append(g.alts, segs)
	}

	return g, nil
}

// rootedSegments compiles one alternative that carries its own root: the extended prefix of
// step 5 and the tilde of step 2 are those of the alternative. unc says that "//" begins a
// network path.
func rootedSegments(alt string, unc bool, ctx PathContext, host hostFS) ([]globSeg, error) {
	unc = unc && strings.HasPrefix(alt, "//")

	// The extended prefix is removed before its question mark becomes a pattern.
	if unc && strings.HasPrefix(alt, "//?/") {
		alt, unc = alt[4:], false

		switch {
		case len(alt) > 4 && strings.EqualFold(alt[:4], "UNC/"):
			alt, unc = "//"+alt[4:], true
		case !hasDrive(alt) || (len(alt) > 2 && alt[2] != '/'):
			return nil, badGlob("invalid extended path")
		}
	}

	rest, tilde := strings.CutPrefix(alt, "~")
	if !tilde {
		return globSegments("", alt, unc)
	}

	home, info := normalisePath("~", ctx, host)
	if info.Unresolved || (rest != "" && rest[0] != '/') {
		return nil, badGlob("a tilde that is not the known home directory")
	}

	return globSegments(home, rest, false)
}

// globUnder compiles pattern below base, a normalised path that is taken as text ("" for a
// glob that carries its own root). fold is step 9.
func globUnder(base, pattern string, fold bool) (*Glob, error) {
	alts, err := globAlternatives(pattern, fold)
	if err != nil {
		return nil, err
	}

	g := &Glob{alts: make([][]globSeg, 0, len(alts))}

	for _, alt := range alts {
		segs, err := globSegments(base, alt, false)
		if err != nil {
			return nil, err
		}

		g.alts = append(g.alts, segs)
	}

	return g, nil
}

// globAlternatives applies steps 7 and 9 to a glob and multiplies out its alternatives.
func globAlternatives(pattern string, fold bool) ([]string, error) {
	// Step 7: like a path, a glob that NFC could change is refused.
	if len(pattern) > MaxGlobBytes || strings.ContainsAny(pattern, "\x00$") || !nfcInert(pattern) {
		return nil, badGlob("too long, holding NUL or a variable, or not known to be in NFC")
	}

	if fold {
		pattern = strings.ToLower(pattern)
	}

	return expandBraces(pattern)
}

// expandBraces multiplies out the "{a,b}" groups of a glob, nested ones too. An escaped brace
// and a brace inside a class are text; so is a "}" that closes nothing.
func expandBraces(s string) ([]string, error) {
	open, depth := 0, 0

	var commas []int

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			i = max(i, classEnd(s, i))
		case '{':
			if depth++; depth == 1 {
				open = i
			}
		case ',':
			if depth == 1 {
				commas = append(commas, i)
			}
		case '}':
			if depth == 0 {
				continue
			}

			if depth--; depth > 0 {
				continue
			}

			var out []string

			start := open + 1

			for _, end := range append(commas, i) {
				alts, err := expandBraces(s[:open] + s[start:end] + s[i+1:])
				if err != nil {
					return nil, err
				}

				if out = append(out, alts...); len(out) > maxGlobAlternatives {
					return nil, badGlob("too many alternatives")
				}

				start = end + 1
			}

			return out, nil
		}
	}

	if depth > 0 {
		return nil, badGlob("unclosed alternatives")
	}

	return []string{s}, nil
}

// classEnd returns the index of the "]" that closes the class opened at s[i], or -1.
func classEnd(s string, i int) int {
	first := i + 1
	if first < len(s) && s[first] == '^' {
		first++
	}

	for j := first; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == ']' && j > first:
			return j
		}
	}

	return -1
}

// globSegments turns one alternative into segments: steps 5 and 6 for a glob. Every pattern
// segment is validated here, so that matching cannot meet a malformed one.
func globSegments(base, alt string, unc bool) ([]globSeg, error) {
	var segs []globSeg

	switch {
	case base != "":
		names, ok := pathSegments(base)
		if !ok || (alt != "" && alt[0] != '/') {
			return nil, badGlob("not a path below its base")
		}

		for _, name := range names {
			segs = append(segs, globSeg{text: name, literal: true})
		}
	case unc && strings.HasPrefix(alt, "//"):
		segs = []globSeg{{literal: true}, {literal: true}}
	case strings.HasPrefix(alt, "/"):
		segs = []globSeg{{literal: true}}
	case hasDrive(alt) && (len(alt) == 2 || alt[2] == '/'):
		segs, alt = []globSeg{{text: strings.ToLower(alt[:2]), literal: true}}, alt[2:]
	case alt != "**" && !strings.HasPrefix(alt, "**/"):
		return nil, badGlob("neither absolute nor beginning with a double star")
	}

	root := len(segs)
	if base != "" {
		// Tilde expansion precedes cleaning: only the filesystem root is protected,
		// not the home directory. UNC roots include both the server and the share.
		root = 1
		if strings.HasPrefix(base, "//") {
			root = 4
		}
	}

	for _, seg := range strings.Split(alt, "/") {
		switch seg {
		case "", ".":
		case "..":
			segs = segs[:max(len(segs)-1, root)]
		case "**":
			segs = append(segs, globSeg{any: true})
		default:
			// path.Match treats a leading ! as literal; doublestar treats it as
			// negation. Refuse that spelling until the engine swap (§4.5).
			for i := 0; i < len(seg); i++ {
				switch seg[i] {
				case '\\':
					i++
				case '[':
					if i+1 < len(seg) && seg[i+1] == '!' {
						return nil, badGlob("unsupported class negation")
					}
					i = max(i, classEnd(seg, i))
				}
			}

			if _, err := path.Match(seg, ""); err != nil {
				return nil, badGlob("malformed pattern")
			}

			segs = append(segs, globSeg{text: seg})
		}
	}

	return segs, nil
}

// pathSegments splits a normalised path at its slashes. The first segment stands for the
// root: "" for "/", "c:" for a drive, and two empty segments for a network path. It reports
// false for a path that is empty, too long, relative or not clean.
func pathSegments(p string) ([]string, bool) {
	if p == "" || len(p) > MaxPathBytes {
		return nil, false
	}

	if p == "/" || (len(p) == 3 && hasDrive(p) && p[2] == '/') {
		p = p[:len(p)-1]
	}

	segs := strings.Split(p, "/")
	root := 1

	switch {
	case strings.HasPrefix(p, "//"):
		root = 2
	case segs[0] != "" && (len(segs[0]) != 2 || !hasDrive(segs[0])):
		return nil, false
	}

	for _, seg := range segs[root:] {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false
		}
	}

	return segs, true
}

// Match reports whether the glob matches p, a path as NormalisePath returns it. A path that
// is empty (unresolved, §4.3), relative or not clean matches nothing.
func (g *Glob) Match(p string) bool {
	name, ok := pathSegments(p)

	return ok && g.matchSegments(name)
}

func (g *Glob) matchSegments(name []string) bool {
	if g == nil {
		return false
	}

	for _, alt := range g.alts {
		if matchSegments(alt, name) {
			return true
		}
	}

	return false
}

// below reports whether the glob names a location below the directory name: the segments of
// the directory match the first segments of an alternative, before any "**".
func (g *Glob) below(name []string) bool {
	return slices.ContainsFunc(g.alts, func(alt []globSeg) bool {
		if len(alt) <= len(name) {
			return false
		}

		for i, seg := range name {
			if alt[i].any || !alt[i].matches(seg) {
				return false
			}
		}

		return true
	})
}

// matchSegments matches segment by segment. After a mismatch it returns to the last "**" and
// lets it take one segment more, which is enough because "**" takes any segments.
func matchSegments(pat []globSeg, name []string) bool {
	pi, ni, starP, starN := 0, 0, -1, 0

	for ni < len(name) {
		switch {
		case pi < len(pat) && pat[pi].any:
			starP, starN = pi, ni
			pi++
		case pi < len(pat) && pat[pi].matches(name[ni]):
			pi++
			ni++
		case starP >= 0:
			starN++
			pi, ni = starP+1, starN
		default:
			return false
		}
	}

	for pi < len(pat) && pat[pi].any {
		pi++
	}

	return pi == len(pat)
}
