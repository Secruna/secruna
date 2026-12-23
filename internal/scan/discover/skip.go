// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// isSkipName reports the directory names the walk does not enter at any
// depth (scan-engine §2.5 step 4). env is skipped only when it holds
// pyvenv.cfg; .git is never entered and is handled by skipDir.
func isSkipName(name string) bool {
	switch name {
	case ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "vendor",
		"third_party", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache",
		".pytest_cache", ".ruff_cache", "dist", "build", "target", "out", ".next", ".nuxt",
		".svelte-kit", ".gradle", ".terraform", ".serverless", ".cache", "coverage", "Pods",
		"DerivedData", ".idea":
		return true
	}
	return false
}

// glob is a compiled doublestar pattern over a /-separated path: "**" is a
// whole segment matching zero or more segments; {a,b} alternatives (nested
// allowed) are expanded at compile time; other segments use the syntax of
// path.Match (*, ?, [...]), which never crosses a "/", with a class negated
// by "!" as well as "^". Matching costs time linear in the product of
// pattern and path segments, however many "**" a pattern holds.
type glob struct {
	alts [][]string
}

// maxGlobAlternatives bounds the brace expansion of one pattern.
const maxGlobAlternatives = 64

// Limits of walk.exclude_paths, which the scan configuration of a scanned
// repository may set.
const (
	// MaxExcludePaths is the number of walk.exclude_paths entries accepted.
	MaxExcludePaths = 256
	// MaxGlobBytes is the length of one candidate or exclude pattern.
	MaxGlobBytes = 1024
)

var errGlobBraces = errors.New("discover: unbalanced braces or too many alternatives in glob")

func compileGlob(pattern string) (glob, error) {
	if len(pattern) > MaxGlobBytes {
		return glob{}, fmt.Errorf("discover: glob longer than %d bytes", MaxGlobBytes)
	}
	alts, err := expandBraces(pattern)
	if err != nil {
		return glob{}, err
	}
	var g glob
	for _, a := range alts {
		if a == "" || strings.HasPrefix(a, "/") {
			return glob{}, errors.New("discover: empty or absolute glob")
		}
		segs := strings.Split(path.Clean(a), "/")
		for i, s := range segs {
			if s == "**" {
				continue
			}
			segs[i] = bangClass(s)
			if _, err := path.Match(segs[i], ""); err != nil {
				return glob{}, fmt.Errorf("discover: bad glob segment: %w", err)
			}
		}
		g.alts = append(g.alts, segs)
	}
	return g, nil
}

// expandBraces expands the first top-level {…} group of p and recurses; a
// backslash escapes the next byte. An unbalanced brace, or more than
// maxGlobAlternatives results, is an error.
func expandBraces(p string) ([]string, error) {
	open, depth := -1, 0
	var commas []int
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '{':
			if depth == 0 {
				open = i
			}
			depth++
		case ',':
			if depth == 1 {
				commas = append(commas, i)
			}
		case '}':
			if depth == 0 {
				return nil, errGlobBraces
			}
			if depth--; depth > 0 {
				continue
			}
			var out []string
			for k, from := range append([]int{open}, commas...) {
				to := i
				if k < len(commas) {
					to = commas[k]
				}
				sub, err := expandBraces(p[:open] + p[from+1:to] + p[i+1:])
				if err != nil {
					return nil, err
				}
				if out = append(out, sub...); len(out) > maxGlobAlternatives {
					return nil, errGlobBraces
				}
			}
			return out, nil
		}
	}
	if depth != 0 {
		return nil, errGlobBraces
	}
	return []string{p}, nil
}

// bangClass rewrites the doublestar negation "[!" of a segment to the "[^"
// of path.Match; a "!" escaped or inside a class stays literal.
func bangClass(seg string) string {
	b := []byte(seg)
	inClass := false
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '\\':
			i++
		case inClass && b[i] == ']':
			inClass = false
		case !inClass && b[i] == '[':
			inClass = true
			if i+1 < len(b) && b[i+1] == '!' {
				b[i+1] = '^'
				i++
			}
		}
	}
	return string(b)
}

func (g glob) match(name string) bool {
	segs := strings.Split(name, "/")
	for _, a := range g.alts {
		if matchSegs(a, segs) {
			return true
		}
	}
	return false
}

// namesDir reports whether the directory dir (its segments) is named by a
// literal segment of the pattern: the pattern's leading segments match dir,
// its last segment by a segment without wildcards, and the pattern goes on
// below it. "**/.idea/x" names a/.idea; "**/x" names no directory.
func (g glob) namesDir(dir []string) bool {
	for _, a := range g.alts {
		if namesDirSegs(a, dir) {
			return true
		}
	}
	return false
}

// namesDirSegs: some literal segment pat[i], not the last, equals the last
// segment of dir, and pat[:i] matches the segments before it.
func namesDirSegs(pat, dir []string) bool {
	if len(dir) == 0 {
		return false
	}
	last := len(dir) - 1
	prefix := prefixMatches(pat, dir[:last])
	for i := 0; i+1 < len(pat); i++ {
		if prefix[i] && !strings.ContainsAny(pat[i], `*?[\`) && pat[i] == dir[last] {
			return true
		}
	}
	return false
}

func matchSegs(pat, name []string) bool {
	return prefixMatches(pat, name)[len(pat)]
}

// prefixMatches reports, for each i in 0..len(pat), whether pat[:i] matches
// all of name. It fills one row per pattern segment: reach[j] is true when
// the segments so far match name[:j].
func prefixMatches(pat, name []string) []bool {
	out := make([]bool, len(pat)+1)
	reach := make([]bool, len(name)+1)
	next := make([]bool, len(name)+1)
	reach[0] = true
	out[0] = len(name) == 0
	for i, p := range pat {
		clear(next)
		if p == "**" {
			seen := false
			for j := range reach {
				seen = seen || reach[j]
				next[j] = seen
			}
		} else {
			for j := 1; j <= len(name); j++ {
				if reach[j-1] {
					next[j], _ = path.Match(p, name[j-1])
				}
			}
		}
		reach, next = next, reach
		out[i+1] = reach[len(name)]
	}
	return out
}

// literalDir is the directory part of a pattern before its first wildcard
// segment: the discovery location the pattern names ("" for a root file or
// a pattern that starts with a wildcard).
func literalDir(pattern string) string {
	segs := strings.Split(path.Clean(pattern), "/")
	var lit []string
	for _, s := range segs[:len(segs)-1] {
		if strings.ContainsAny(s, `*?[\{`) {
			break
		}
		lit = append(lit, s)
	}
	return strings.Join(lit, "/")
}

// isLocation reports whether the directory p is, contains or lies inside a
// discovery location, so that a skipped name there is still walked
// (for example .github/workflows/build/), or whether a candidate row names
// p by a literal segment after a wildcard (for example a/.idea for
// "**/.idea/<file>").
func (w *Walker) isLocation(p string) bool {
	for _, l := range w.locations {
		if p == l || strings.HasPrefix(p, l+"/") || strings.HasPrefix(l, p+"/") {
			return true
		}
	}
	segs := strings.Split(p, "/")
	for _, g := range w.globs {
		if g.namesDir(segs) {
			return true
		}
	}
	return false
}

// skipDir reports whether the walk must not enter directory p (step 4 and 5).
func (w *Walker) skipDir(fsys walkFS, p, name string) bool {
	if name == ".git" || w.excluded(p) {
		return true
	}
	if (isSkipName(name) || name == "env") && !w.isLocation(p) {
		if name != "env" || exists(fsys, p+"/pyvenv.cfg") {
			return true
		}
	}
	// A nested work tree or a checked-out submodule holds .git (directory or
	// gitlink file); it is a separate unit.
	return exists(fsys, p+"/.git")
}

func (w *Walker) excluded(p string) bool {
	for _, g := range w.exclude {
		if g.match(p) {
			return true
		}
	}
	return false
}

func exists(fsys walkFS, p string) bool {
	_, err := fsys.Lstat(p)
	return err == nil
}
