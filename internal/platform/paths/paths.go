// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"errors"
	"fmt"
	"slices"
	"strings"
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

// msgEnvRootMissing never contains the variable's value (scan-engine §3.3).
const msgEnvRootMissing = "the variable does not name an existing directory; the default root is used"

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
	dir  string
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
	b := builder{r: r, env: env, seen: map[string]bool{}, vars: map[string]envValue{}, dirs: map[string]bool{}}
	b.resolve()
	// A home that is a filesystem root ("/" in many containers) is not the "~"
	// prefix, so that system files keep their fixed absolute paths.
	if !homeIsRoot {
		r.prefixes = append(r.prefixes, prefix{name: "~", dir: r.home})
	}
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
// otherwise the path itself. Separators are always "/".
func (r *Resolver) Logical(abs string) string {
	p := r.norm(abs)
	best, bestLen := "", -1
	for _, c := range r.prefixes {
		d := r.norm(c.dir)
		if len(d) > bestLen && r.under(p, d) {
			best, bestLen = c.name, len(d)
		}
	}
	if bestLen < 0 {
		return strings.ReplaceAll(p, `\`, "/")
	}
	rest := strings.TrimLeft(p[bestLen:], `/\`)
	if rest == "" {
		return best
	}
	return best + "/" + strings.ReplaceAll(rest, `\`, "/")
}

// under reports whether p is dir or below it; case-insensitive on Windows.
func (r *Resolver) under(p, dir string) bool {
	if len(p) < len(dir) {
		return false
	}
	head := p[:len(dir)]
	if r.windows {
		if !strings.EqualFold(head, dir) {
			return false
		}
	} else if head != dir {
		return false
	}
	return len(p) == len(dir) || p[len(dir)] == '/' || (r.windows && p[len(dir)] == '\\')
}

func (r *Resolver) norm(p string) string {
	if r.windows {
		p = strings.ReplaceAll(p, "/", `\`)
	}
	if t := trimSep(p); t != "" {
		return t
	}
	return p
}

func (r *Resolver) isAbs(p string) bool {
	if !r.windows {
		return strings.HasPrefix(p, "/")
	}
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))
}

// join appends elements, written with "/", using the separator of the target
// operating system.
func (r *Resolver) join(base string, elems ...string) string {
	sep := "/"
	if r.windows {
		sep = `\`
	}
	out := trimSep(base)
	for _, e := range elems {
		out += sep + strings.ReplaceAll(e, "/", sep)
	}
	return out
}

func trimSep(p string) string { return strings.TrimRight(p, `/\`) }

// cleanHome drops trailing separators from an absolute home directory but
// keeps a filesystem root ("/", "C:\") a root, and reports whether it is one.
func (r *Resolver) cleanHome(home string) (string, bool) {
	t := trimSep(home)
	switch {
	case t == "":
		return home[:1], true
	case r.windows && len(t) == 2 && t[1] == ':':
		return t + `\`, true
	}
	return t, false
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
// directory. A value that is set but unusable raises env_root_missing once.
func (b *builder) variable(name string) (string, bool) {
	v, ok := b.lookup(name)
	if !ok || v == "" {
		return "", false
	}
	if !b.r.isAbs(v) || !b.exists(v) {
		if !b.seen[name] {
			b.seen[name] = true
			b.r.diags = append(b.r.diags, Diagnostic{
				Code: CodeEnvRootMissing, Class: "info", Key: name, Message: msgEnvRootMissing,
			})
		}
		return "", false
	}
	if !b.seen[name] {
		b.seen[name] = true
		b.r.prefixes = append(b.r.prefixes, prefix{name: "$" + name, dir: v})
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
// none exists, ~/.cursor is kept as the place to look, but not active.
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
			}
		}
	}
	def := r.join(r.home, ".cursor")
	switch {
	case b.exists(def):
		b.add(RootCursorCLI, def, "", len(r.roots) == n)
	case len(r.roots) == n:
		b.add(RootCursorCLI, def, "", false)
	}
}

func (b *builder) add(name RootName, dir, envVar string, isActive bool) {
	b.r.roots = append(b.r.roots, Root{Name: name, Dir: dir, Var: envVar, Active: isActive})
}
