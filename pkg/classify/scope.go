// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"path"
	"strings"
)

// Names of the built-in scopes that Scope.InScope is asked about
// (guard-classification §4.4).
const (
	ScopeGuard   = "guard"
	ScopeSecrets = "secrets"
)

// Scope is the classification scope of guard-classification §6.2: where a
// command may read and write without being raised. Every directory is an
// absolute path in the form Normalise returns (forward slashes, no trailing
// slash, case-folded where the operating system folds).
//
// Of the Roots and Exclude entries that hold a path, the longest decides: a
// path is inside the roots when that entry is a root. A root below an
// exclusion is therefore inside, an exclusion below a root outside, and a
// directory that is both is outside.
type Scope struct {
	// Roots are the directories a command may read.
	Roots []string
	// Writable are the directories, inside the roots, where a write does not
	// raise a segment (the temporary directories of the product default).
	Writable []string
	// ReadOnly are the directories, inside the roots, where a write raises a
	// segment to unknown.
	ReadOnly []string
	// Exclude are the directories that are outside although a root holds them.
	Exclude []string
	// Home is the home directory, for a leading ~ and for the shell profiles.
	Home string
	// Cwd is the working directory of the first segment; the first root when
	// empty. With neither, relative paths are unresolved. A read segment in
	// an unresolved or out-of-root directory is raised to unknown even when
	// it has no explicit path operands.
	Cwd string
	// Normalise turns a path word into an absolute path, given the tracked
	// working directory (empty when unresolved). ok is false when the path is
	// unresolved (§4.3); exists says that the file system has it. Guard passes
	// pkg/action.NormalisePath here, which resolves links: pkg/classify does
	// not import pkg/action (doc.go). When nil, paths are normalised lexically
	// and nothing is known to exist; ReadOnly and Exclude then hold a path in
	// any spelling of its case, Roots and Writable only in their own.
	Normalise func(word, cwd string) (path string, exists, ok bool)
	// InScope reports whether a normalised path is in the built-in scope
	// ScopeGuard or ScopeSecrets. When nil, only the lists of §6.6 rules 2.6
	// and 2.7 apply.
	InScope func(path, scope string) bool
}

// normalise is sc.Normalise, or the lexical default: a leading ~, $HOME or
// ${HOME} is the home directory, a relative path is joined to cwd, the result
// is cleaned. Any other expansion, a glob character, ~user and a relative
// path without a directory are unresolved.
func (sc *Scope) normalise(word, cwd string) (string, bool, bool) {
	if sc.Normalise != nil {
		return sc.Normalise(word, cwd)
	}
	for _, v := range [...]string{"~", "$HOME", "${HOME}"} {
		if rest, ok := strings.CutPrefix(word, v); ok && sc.Home != "" && (rest == "" || rest[0] == '/') {
			word = sc.Home + rest
			break
		}
	}
	switch {
	case word == "" || word[0] == '~' || strings.ContainsAny(word, "$`*?["):
		return "", false, false
	case word[0] != '/' && cwd == "":
		return "", false, false
	case word[0] != '/':
		word = cwd + "/" + word
	}
	return path.Clean(word), false, true
}

// holds returns the length of the longest entry of dirs that is p or a
// directory above it, and -1 when there is none.
func holds(dirs []string, p string) int {
	best := -1
	for _, d := range dirs {
		if d == "" {
			continue // an empty entry names no directory
		}
		d = strings.TrimSuffix(d, "/")
		if (p == d || strings.HasPrefix(p, d+"/")) && len(d) > best {
			best = len(d)
		}
	}
	return best
}

// inRoots reports whether p is inside the roots. An unresolved path (the
// empty string) is outside.
func (sc *Scope) inRoots(p string) bool {
	return p != "" && holds(sc.Roots, p) > sc.restricts(sc.Exclude, p)
}

// restricts is holds for a list whose entries raise a segment. The lexical
// default does not know whether the file system folds case, so it takes
// another spelling of an entry for the entry. An injected Normalise has folded
// the path already.
func (sc *Scope) restricts(dirs []string, p string) int {
	best := holds(dirs, p)
	if sc.Normalise != nil {
		return best
	}
	low := strings.ToLower(p)
	for _, d := range dirs {
		if len(d) > best && holds([]string{strings.ToLower(d)}, low) >= 0 {
			best = len(strings.TrimSuffix(d, "/"))
		}
	}
	return best
}

// readOnly and writable say what a write to a path inside the roots is.
func (sc *Scope) readOnly(p string) bool { return sc.restricts(sc.ReadOnly, p) >= 0 }
func (sc *Scope) writable(p string) bool { return holds(sc.Writable, p) >= 0 }

// profiles are the files below the home directory whose change alters later
// commands (§6.6 rule 2.6); a name ending in "/" is a directory.
func profiles() []string {
	return []string{
		".zshrc", ".bashrc", ".bash_profile", ".profile", ".zprofile", ".config/fish/config.fish", ".gitconfig",
		"library/launchagents/", "library/launchdaemons/",
	}
}

// selfModify reports whether a write to p changes agent configuration, a
// shell profile or a file of scope guard (§6.6 rule 2.6). Names compare
// without case, so that a folded path matches.
func (sc *Scope) selfModify(p string) bool {
	if p == "" {
		return false
	}
	if sc.InScope != nil && sc.InScope(p, ScopeGuard) {
		return true
	}
	low := strings.ToLower(p)
	for _, dir := range [...]string{"/.claude/", "/.cursor/", "/.codex/"} {
		if strings.Contains(low+"/", dir) {
			return true
		}
	}
	switch path.Base(low) {
	case ".mcp.json", "agents.md", "claude.md":
		return true
	}
	rel, ok := strings.CutPrefix(low, strings.ToLower(strings.TrimSuffix(sc.Home, "/"))+"/")
	if !ok || sc.Home == "" {
		return false
	}
	for _, f := range profiles() {
		if rel == f || strings.HasSuffix(f, "/") && strings.HasPrefix(rel+"/", f) {
			return true
		}
	}
	return false
}
