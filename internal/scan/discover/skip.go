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
// path.Match (*, ?, [...]), which never crosses a "/".
type glob struct {
	alts [][]string
}

// maxGlobAlternatives bounds the brace expansion of one pattern.
const maxGlobAlternatives = 64

var errGlobBraces = errors.New("discover: unbalanced braces or too many alternatives in glob")

func compileGlob(pattern string) (glob, error) {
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
		for _, s := range segs {
			if s == "**" {
				continue
			}
			if _, err := path.Match(s, ""); err != nil {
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

func namesDirSegs(pat, dir []string) bool {
	if len(dir) == 0 || len(pat) < 2 {
		return false
	}
	if pat[0] == "**" {
		// "**" may span zero or more segments, but never the named one.
		for i := 0; i < len(dir); i++ {
			if namesDirSegs(pat[1:], dir[i:]) {
				return true
			}
		}
		return false
	}
	if ok, _ := path.Match(pat[0], dir[0]); !ok {
		return false
	}
	if len(dir) == 1 {
		return !strings.ContainsAny(pat[0], `*?[\`)
	}
	return namesDirSegs(pat[1:], dir[1:])
}

func matchSegs(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(name); i++ {
				if matchSegs(pat[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], name[0]); !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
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
