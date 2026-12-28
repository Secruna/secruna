// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RootName names one configuration root of scan-engine §2.4.
type RootName string

// The seven configuration roots of scan-engine §2.4, in table order.
const (
	RootClaude     RootName = "$CLAUDE"
	RootCodex      RootName = "$CODEX"
	RootCopilot    RootName = "$COPILOT"
	RootCursorCLI  RootName = "$CURSOR_CLI"
	RootVSCodeUser RootName = "vscode_user"
	RootFish       RootName = "fish"
	RootZsh        RootName = "zsh"
)

// CodeEnvRootMissing is the info diagnostic of scan-engine §3.3: a
// relocation variable is set but does not name an existing directory.
const CodeEnvRootMissing = "env_root_missing"

// CodePermissionDenied is the warning diagnostic of scan-engine §3.3: a
// directory named through a relocation variable could not be checked, so it is
// unknown whether it exists.
const CodePermissionDenied = "permission_denied"

// The messages never contain the variable's value (scan-engine §3.3).
const (
	msgEnvRootMissing   = "the variable does not name an existing directory; the default root is used"
	msgPermissionDenied = "a directory named through the variable could not be checked; it is not used"
)

// Root is one resolved configuration root, as recorded in
// inventory.config_roots: the directory, the variable that relocated it ("" for
// the default) and whether it is the active one. Only $CURSOR_CLI can have
// more than one root: every existing candidate, the first one active. When no
// Cursor candidate exists, ~/.cursor is listed with Active false, so that
// discovery still knows where to look.
type Root struct {
	Name   RootName
	Dir    string
	Var    string
	Active bool
}

// Diagnostic is a diagnostic record of scan-engine §3.3 raised while
// resolving roots. Key names the variable.
type Diagnostic struct {
	Code    string
	Class   string
	Key     string
	Message string
}

// Env is the injected operating system and environment, so that every path
// decision is testable on any runner.
type Env struct {
	// OS is a GOOS value: "darwin", "linux" or "windows".
	OS string
	// Home is the absolute home directory of the user.
	Home string
	// LookupEnv reports the value of an environment variable.
	LookupEnv func(name string) (string, bool)
	// Exists reports whether a directory exists at the path.
	Exists func(path string) bool
	// Denied reports whether a missing permission kept Exists from finding out.
	// It is optional; without it such a directory counts as missing.
	Denied func(path string) bool
}

// Resolver holds the roots resolved once for one run and renders logical
// paths. It is immutable after New.
type Resolver struct {
	windows bool
	home    string
	roots   []Root
	diags   []Diagnostic
	// prefixes are the relocation variables that were used, for Logical.
	prefixes []prefix
}

type prefix struct {
	name string // "$CLAUDE_CONFIG_DIR" or "~"
	dir  string // in the form of clean
}

// New resolves every root of scan-engine §2.4 from env. It refuses an
// unknown operating system, a missing or relative home directory and missing
// functions rather than guess.
func New(env Env) (*Resolver, error) {
	switch env.OS {
	case "darwin", "linux", "windows":
	default:
		return nil, fmt.Errorf("paths: unsupported operating system %q", env.OS)
	}
	if env.LookupEnv == nil || env.Exists == nil {
		return nil, errors.New("paths: environment lookup and directory test are required")
	}
	r := &Resolver{windows: env.OS == "windows"}
	if !r.isAbs(env.Home) {
		return nil, errors.New("paths: the home directory is not an absolute path")
	}
	home, homeIsRoot := r.cleanHome(env.Home)
	r.home = home
	// A home that is a filesystem root ("/" in many containers) is not the "~"
	// prefix, so that system files keep their fixed absolute paths. It comes
	// first, so that a variable that names the home directory itself does not
	// replace "~".
	if !homeIsRoot {
		r.prefixes = []prefix{{name: "~", dir: r.clean(r.home)}}
	}
	b := builder{r: r, env: env, seen: map[string]bool{}, vars: map[string]envValue{}, dirs: map[string]bool{}}
	b.resolve()
	return r, nil
}

// Home returns the user's home directory.
func (r *Resolver) Home() string { return r.home }

// Roots returns every resolved root in the order of the table of
// scan-engine §2.4.
func (r *Resolver) Roots() []Root { return slices.Clone(r.roots) }

// Diagnostics returns the diagnostics raised during resolution, in
// resolution order, at most one per variable.
func (r *Resolver) Diagnostics() []Diagnostic { return slices.Clone(r.diags) }

// Logical renders an absolute path in the form of scan-engine §5.3: under a
// relocated root as "$VARIABLE/…", under the home directory as "~/…",
// otherwise the path itself. Separators are always "/"; dot segments and
// repeated separators are resolved without reading the file system.
//
// The comparison is by name. Links are not resolved, so a caller passes the
// path as it was built from Home or Roots, not its link target, which would
// keep its absolute form. Unicode is not normalised: the result has the
// composition of the path given, and a prefix in another composition does not
// match.
func (r *Resolver) Logical(abs string) string {
	p := r.clean(abs)
	best, bestRest, bestLen := "", "", -1
	for _, c := range r.prefixes {
		if len(c.dir) <= bestLen {
			continue
		}
		if rest, ok := r.below(p, c.dir); ok {
			best, bestRest, bestLen = c.name, rest, len(c.dir)
		}
	}
	if bestLen < 0 {
		return p
	}
	if bestRest == "" {
		return best
	}
	return best + "/" + bestRest
}

// below returns the part of p after dir and whether p is dir or below it, both
// in the form of clean; case-insensitive on Windows.
func (r *Resolver) below(p, dir string) (string, bool) {
	head := strings.TrimSuffix(dir, "/") // only a volume root ends in "/"
	rest, ok := strings.CutPrefix(p, head)
	if r.windows {
		rest, ok = cutPrefixFold(p, head)
	}
	if !ok || (rest == "" && head != dir) || (rest != "" && rest[0] != '/') {
		return "", false
	}
	return strings.TrimPrefix(rest, "/"), true
}

// cutPrefixFold is strings.CutPrefix with the case rule of Windows file names.
// It compares by character, because two cases may differ in byte length.
func cutPrefixFold(p, head string) (string, bool) {
	for i, want := range head {
		got, n := utf8.DecodeRuneInString(p)
		if n == 0 || !sameFold(got, want) || (got == utf8.RuneError && p[0] != head[i]) {
			return "", false
		}
		p = p[n:]
	}
	return p, true
}

// sameFold maps one character to one upper-case character. Windows keeps the
// few characters outside ASCII whose other case is an ASCII letter apart from
// that letter, for example the Kelvin sign from "k".
func sameFold(a, b rune) bool {
	return a == b || ((a < utf8.RuneSelf) == (b < utf8.RuneSelf) && unicode.ToUpper(a) == unicode.ToUpper(b))
}

// clean writes p with "/" and without dot segments, repeated separators and a
// trailing separator, except that of a volume root. A backslash is a separator
// only on Windows.
func (r *Resolver) clean(p string) string {
	if p == "" {
		return ""
	}
	if !r.windows {
		return path.Clean(p)
	}
	p = strings.ReplaceAll(p, `\`, "/")
	switch {
	case strings.HasPrefix(p, "//"): // UNC
		return "/" + path.Clean(p[1:])
	case len(p) >= 3 && p[1] == ':' && p[2] == '/':
		return p[:2] + path.Clean(p[2:])
	}
	return path.Clean(p)
}

// isAbs reports whether p is absolute. On Windows that is a drive with a
// separator or a UNC path; "C:dir" and "\dir" depend on the current directory
// or drive.
func (r *Resolver) isAbs(p string) bool {
	if !r.windows {
		return strings.HasPrefix(p, "/")
	}
	if len(p) < 3 {
		return false
	}
	if r.isSep(p[0]) && r.isSep(p[1]) {
		return !r.isSep(p[2])
	}
	return p[1] == ':' && r.isSep(p[2]) &&
		((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))
}

func (r *Resolver) isSep(c byte) bool { return c == '/' || (r.windows && c == '\\') }

// join appends elements, written with "/", using the separator of the target
// operating system.
func (r *Resolver) join(base string, elems ...string) string {
	sep := "/"
	if r.windows {
		sep = `\`
	}
	out := r.trimSep(base)
	for _, e := range elems {
		out += sep + strings.ReplaceAll(e, "/", sep)
	}
	return out
}

func (r *Resolver) trimSep(p string) string {
	for p != "" && r.isSep(p[len(p)-1]) {
		p = p[:len(p)-1]
	}
	return p
}

// trimDir removes trailing separators from an absolute path but keeps the one
// of a volume root: "/" and `C:\` without it are not absolute.
func (r *Resolver) trimDir(p string) string {
	t := r.trimSep(p)
	if !r.isAbs(t) {
		return p[:len(t)+1]
	}
	return t
}

// cleanHome drops trailing separators from an absolute home directory but
// keeps a filesystem root ("/", "C:\") a root, and reports whether it is one.
func (r *Resolver) cleanHome(home string) (string, bool) {
	t := r.trimDir(home)
	bare := r.trimSep(t)
	return t, bare == "" || r.windows && len(bare) == 2 && bare[1] == ':'
}

// builder carries the state of one resolution. vars and dirs memoise the
// injected functions, so that one resolution reads each variable and tests
// each directory once and sees one snapshot of the environment.
type builder struct {
	r    *Resolver
	env  Env
	seen map[string]bool // variables already diagnosed or recorded as prefix
	vars map[string]envValue
	dirs map[string]bool
}

type envValue struct {
	value string
	set   bool
}

func (b *builder) lookup(name string) (string, bool) {
	if v, ok := b.vars[name]; ok {
		return v.value, v.set
	}
	v, ok := b.env.LookupEnv(name)
	b.vars[name] = envValue{value: v, set: ok}
	return v, ok
}

func (b *builder) exists(path string) bool {
	if e, ok := b.dirs[path]; ok {
		return e
	}
	e := b.env.Exists(path)
	b.dirs[path] = e
	return e
}

// denied reports whether a missing permission hides if dir exists.
func (b *builder) denied(dir string) bool { return b.env.Denied != nil && b.env.Denied(dir) }

func (b *builder) diag(code, class, name, msg string) {
	b.r.diags = append(b.r.diags, Diagnostic{Code: code, Class: class, Key: name, Message: msg})
}

func (b *builder) resolve() {
	r := b.r
	b.simple(RootClaude, "CLAUDE_CONFIG_DIR", "", ".claude")
	b.simple(RootCodex, "CODEX_HOME", "", ".codex")
	b.simple(RootCopilot, "COPILOT_HOME", "", ".copilot")
	b.cursor()
	switch b.env.OS {
	case "darwin":
		b.add(RootVSCodeUser, r.join(r.home, "Library/Application Support/Code"), "", true)
	case "linux":
		b.simple(RootVSCodeUser, "XDG_CONFIG_HOME", "Code", ".config/Code")
	default:
		b.simple(RootVSCodeUser, "APPDATA", "Code", "AppData/Roaming/Code")
	}
	b.simple(RootFish, "XDG_CONFIG_HOME", "fish", ".config/fish")
	b.simple(RootZsh, "ZDOTDIR", "", "")
}

// variable returns the value of name when it is set, absolute and an existing
// directory. A value that is set but unusable raises one diagnostic:
// permission_denied when it cannot be checked, else env_root_missing.
func (b *builder) variable(name string) (string, bool) {
	v, ok := b.lookup(name)
	if !ok || v == "" {
		return "", false
	}
	if !b.r.isAbs(v) || !b.exists(v) {
		if !b.seen[name] {
			b.seen[name] = true
			if b.r.isAbs(v) && b.denied(v) {
				b.diag(CodePermissionDenied, "warning", name, msgPermissionDenied)
			} else {
				b.diag(CodeEnvRootMissing, "info", name, msgEnvRootMissing)
			}
		}
		return "", false
	}
	if !b.seen[name] {
		b.seen[name] = true
		b.r.prefixes = append(b.r.prefixes, prefix{name: "$" + name, dir: b.r.clean(v)})
	}
	return v, true
}

// simple resolves "variable (+ sub) → home + def".
func (b *builder) simple(name RootName, envVar, sub, def string) {
	if v, ok := b.variable(envVar); ok {
		dir := v
		if sub != "" {
			dir = b.r.join(v, sub)
		}
		b.add(name, dir, envVar, true)
		return
	}
	dir := b.r.home
	if def != "" {
		dir = b.r.join(b.r.home, def)
	}
	b.add(name, dir, "", true)
}

// cursor tries CURSOR_CONFIG_DIR, $XDG_CONFIG_HOME/cursor (not on Windows) and
// ~/.cursor; every existing candidate is kept and the first is active. When
// none exists, ~/.cursor is kept as the place to look, but not active. A
// ~/.cursor that cannot be checked is kept too, so that reading it reports the
// missing permission.
func (b *builder) cursor() {
	r := b.r
	n := len(r.roots)
	if v, ok := b.variable("CURSOR_CONFIG_DIR"); ok {
		b.add(RootCursorCLI, v, "CURSOR_CONFIG_DIR", len(r.roots) == n)
	}
	if !r.windows {
		if v, ok := b.variable("XDG_CONFIG_HOME"); ok {
			if d := r.join(v, "cursor"); b.exists(d) {
				b.add(RootCursorCLI, d, "XDG_CONFIG_HOME", len(r.roots) == n)
			} else if b.denied(d) {
				b.diag(CodePermissionDenied, "warning", "XDG_CONFIG_HOME", msgPermissionDenied)
			}
		}
	}
	def := r.join(r.home, ".cursor")
	switch {
	case b.exists(def) || b.denied(def):
		b.add(RootCursorCLI, def, "", len(r.roots) == n)
	case len(r.roots) == n:
		b.add(RootCursorCLI, def, "", false)
	}
}

func (b *builder) add(name RootName, dir, envVar string, isActive bool) {
	b.r.roots = append(b.r.roots, Root{Name: name, Dir: dir, Var: envVar, Active: isActive})
}
