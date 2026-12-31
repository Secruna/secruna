// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// hostUnknown is the host of a network-capable program whose destination is not visible. It is
// outside every host set (PR-21).
const hostUnknown = "<unknown>"

// defaultPort returns the default port of a scheme (guard-classification §7.1), or 0.
func defaultPort(scheme string) int {
	return map[string]int{"https": 443, "http": 80, "ssh": 22, "git": 9418}[scheme]
}

// pathGlobs compiles one glob of a custom scope or of path_glob in the dialect of
// guard-classification §4.5, once per pattern. A leading "~" or ${home} is the home
// directory that NewMatcher resolved, a leading ${workspace} every workspace root, a leading
// ${temp} every temporary directory of the operating system; the result has one glob per
// value, and none without a value. No pattern given to action.CompileGlob starts with "~",
// so compiling does no I/O.
func (m *Matcher) pathGlobs(pattern string) ([]*action.Glob, error) {
	if cached, ok := m.globs.Load(pattern); ok {
		globs, _ := cached.([]*action.Glob)

		return globs, nil
	}

	key := pattern

	if rest, ok := strings.CutPrefix(pattern, "~"); ok {
		if m.home == "" || rest != "" && !strings.HasPrefix(rest, "/") && (m.ctx.OS != "windows" || !strings.HasPrefix(rest, `\`)) {
			return nil, errors.New("a tilde that is not the known home directory")
		}

		pattern = "${home}" + rest
	}

	patterns := []string{pattern}

	expand := func(rest string, values []string) {
		patterns = nil
		for _, value := range values {
			patterns = append(patterns, value+rest)
		}
	}

	if rest, ok := strings.CutPrefix(pattern, "${workspace}"); ok {
		expand(rest, m.quoted(m.roots))
	} else if rest, ok := strings.CutPrefix(pattern, "${home}"); ok {
		expand(rest, m.quoted([]string{m.home}))
	} else if rest, ok := strings.CutPrefix(pattern, "${temp}"); ok {
		expand(rest, m.tempDirs())
	}

	globs := make([]*action.Glob, 0, len(patterns))

	for _, p := range patterns {
		glob, err := action.CompileGlob(p, m.ctx)
		if err != nil {
			return nil, err
		}

		globs = append(globs, glob)
	}

	m.globs.Store(key, globs)

	return globs, nil
}

// quoted returns the directories as glob text. A Windows glob has no escape, so there a
// directory is inserted as it is.
func (m *Matcher) quoted(dirs []string) []string {
	out := make([]string, 0, len(dirs))

	for _, dir := range dirs {
		if m.ctx.OS != "windows" && strings.ContainsAny(dir, `\*?[{`) { // a Replacer costs kilobytes, for every scope
			dir = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `{`, `\{`).Replace(dir)
		}

		out = append(out, dir)
	}

	return out
}

// tempDirs returns the directories of ${temp} as globs: those of the built-in scope temp
// (guard-classification §4.4), the variables taken from the environment snapshot.
func (m *Matcher) tempDirs() []string {
	var dirs, vars []string

	switch m.ctx.OS {
	case "windows":
		dirs, vars = []string{"c:/windows/temp"}, []string{"TEMP", "TMP"}
	case "darwin":
		dirs, vars = []string{"/private/tmp", "/private/var/folders/*/*/T"}, []string{"TMPDIR"}
	default:
		dirs, vars = []string{"/tmp", "/var/tmp"}, []string{"TMPDIR"}
	}

	for _, name := range vars {
		if value := strings.TrimRight(m.ctx.Env[name], `/\`); value != "" {
			dirs = append(dirs, m.quoted([]string{value})...)
		}
	}

	return dirs
}

// inScopes reports whether a normalised path is inside the union of the named scopes.
func (m *Matcher) inScopes(path string, names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		return m.builtin.InScope(path, name) ||
			slices.ContainsFunc(m.scopes[name], func(g *action.Glob) bool { return g.Match(path) })
	})
}

// matchPaths holds the path matchers (PR-14, A2). The considered paths are those of the
// action with the operation of path_op, or all. An unresolved path is outside every scope and
// its operation and existence are unknown: path_in does not hold, path_not_in holds
// (guard-classification §4.3). file_exists reads paths[].exists of the considered paths
// that satisfy every path matcher of the rule; it makes no system call.
func (m *Matcher) matchPaths(w When, a *action.Action, globs []*action.Glob) bool {
	if len(w.PathIn)+len(w.PathAnyIn)+len(w.PathNotIn)+len(w.PathGlob) == 0 && w.PathOp == "" && w.FileExists == nil {
		return true
	}

	considered, allIn, anyIn, anyOut, anyGlob := 0, true, false, false, false

	var satisfying []schema.PathRef

	for _, p := range a.Paths {
		if w.PathOp != "" && p.Op != w.PathOp {
			continue
		}

		considered++

		in := len(w.PathIn) == 0 || m.inScopes(p.Path, w.PathIn)
		among := len(w.PathAnyIn) == 0 || m.inScopes(p.Path, w.PathAnyIn)
		out := len(w.PathNotIn) == 0 || !m.inScopes(p.Path, w.PathNotIn)
		globbed := len(w.PathGlob) == 0 || slices.ContainsFunc(globs, func(g *action.Glob) bool { return g.Match(p.Path) })
		allIn, anyIn, anyOut, anyGlob = allIn && in, anyIn || among, anyOut || out, anyGlob || globbed

		if in && among && out && globbed {
			satisfying = append(satisfying, p)
		}
	}

	unresolved := a.PathsUnresolved

	switch {
	case considered == 0 && !unresolved,
		len(w.PathIn) > 0 && (considered == 0 || !allIn || unresolved),
		len(w.PathAnyIn) > 0 && !anyIn,
		len(w.PathNotIn) > 0 && !anyOut && !unresolved,
		len(w.PathGlob) > 0 && !anyGlob:
		return false
	case w.FileExists == nil:
		return true
	case *w.FileExists:
		return slices.ContainsFunc(satisfying, func(p schema.PathRef) bool { return p.Exists != nil && *p.Exists })
	}

	// "None exists" needs a path, and every path known to be missing.
	return len(satisfying) > 0 && !unresolved &&
		!slices.ContainsFunc(satisfying, func(p schema.PathRef) bool { return p.Exists == nil || *p.Exists })
}

// validHostPattern reports whether p has one of the forms of A.4.2, as the schema defines
// host_pattern: an exact host name or "*.domain" in ASCII, or a bracketed IPv6 literal. Any
// other pattern would match no host, and host_not_in on its set would always hold.
func validHostPattern(p string) bool {
	if len(p) == 0 || len(p) > 253 {
		return false
	}

	if six, ok := strings.CutPrefix(p, "["); ok {
		six, ok = strings.CutSuffix(six, "]")

		return ok && six != "" && strings.Trim(six, "0123456789abcdefABCDEF:") == ""
	}

	alnum := func(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z' }

	name := strings.TrimPrefix(p, "*.")
	if name == "" || !alnum(name[0]) || !alnum(name[len(name)-1]) {
		return false
	}

	for i := range len(name) {
		if !alnum(name[i]) && name[i] != '.' && name[i] != '-' {
			return false
		}
	}

	return true
}

// inHosts reports whether a host is in the union of the named host sets (A.4.2): a pattern is
// an exact host name, a bracketed IPv6 literal, or "*.domain" for the sub-domains of a domain
// at any depth and not the domain itself. Hosts compare without case.
func (m *Matcher) inHosts(host string, names []string) bool {
	host = strings.ToLower(host)

	return host != hostUnknown && slices.ContainsFunc(names, func(name string) bool {
		return slices.ContainsFunc(m.hosts[name], func(pattern string) bool {
			if suffix, wild := strings.CutPrefix(pattern, "*"); wild {
				return strings.HasPrefix(suffix, ".") && len(host) > len(suffix) && strings.HasSuffix(host, suffix)
			}

			return host == pattern
		})
	})
}

// matchHosts holds the host matchers (PR-20, PR-21) on the hosts of the whole action. Every
// one of them needs a host; scheme and port must hold for every host reference, and a
// reference without a written port has the default port of its scheme.
func (m *Matcher) matchHosts(w When, hosts []schema.HostRef) bool {
	if len(w.HostIn)+len(w.HostAnyIn)+len(w.HostNotIn)+len(w.Scheme)+len(w.Port) == 0 {
		return true
	}

	inside := func(names []string) func(schema.HostRef) bool {
		return func(h schema.HostRef) bool { return m.inHosts(h.Host, names) }
	}
	outside := func(names []string) func(schema.HostRef) bool {
		return func(h schema.HostRef) bool { return !m.inHosts(h.Host, names) }
	}

	switch {
	case len(hosts) == 0,
		len(w.HostIn) > 0 && slices.ContainsFunc(hosts, outside(w.HostIn)),
		len(w.HostAnyIn) > 0 && !slices.ContainsFunc(hosts, inside(w.HostAnyIn)),
		len(w.HostNotIn) > 0 && !slices.ContainsFunc(hosts, outside(w.HostNotIn)),
		len(w.Scheme) > 0 && slices.ContainsFunc(hosts, func(h schema.HostRef) bool { return !listed(w.Scheme, h.Scheme) }):
		return false
	}

	return len(w.Port) == 0 || !slices.ContainsFunc(hosts, func(h schema.HostRef) bool {
		port := h.Port
		if port == 0 {
			port = defaultPort(h.Scheme)
		}

		return port == 0 || !slices.Contains(w.Port, port)
	})
}
