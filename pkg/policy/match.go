// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// Caps of SEC-5 for a pattern that a policy supplies and for the text it is matched against.
const (
	maxPatternBytes = 1024
	maxSubjectBytes = 64 << 10
)

// ErrSets is wrapped by the error of NewMatcher. The error text never holds a glob, a host
// pattern or a name of the policy.
var ErrSets = errors.New("policy: a scope, host set or time entry cannot be compiled")

// ErrPattern identifies a when pattern that cannot be compiled. Errors wrapping it
// name only the matcher key, never the pattern or action data.
var ErrPattern = errors.New("policy: a matcher pattern cannot be compiled")

// ErrSubject identifies a value of the subject longer than the 64 KiB of SEC-5 that a pattern
// would be matched against. Such a value is unknown: it neither matches nor fails to match.
var ErrSubject = errors.New("policy: a matched value is longer than 64 KiB")

// ErrArgs identifies words that an args_match or args_match_none matcher, or a program pattern
// containing "/", would read and the subject does not hold: they do not line up with the
// segments (in number, or by the program words of Written), or the command was cut off by the
// client or refused by a parser. Such words are unknown: they neither match nor fail to match,
// and Evaluate lets a rule with an argument matcher that does not allow decide (SEC-3).
var ErrArgs = errors.New("policy: the words of a shell command are not known")

// ErrUndefined identifies a scope, host set, freeze or window name of a when block that the
// sets do not define. Validation refuses it first (POL-E011).
var ErrUndefined = errors.New("policy: a when block names an undefined set")

// compileRegexp compiles every regular expression of the matchers.
var compileRegexp = regexp.Compile //nolint:gochecknoglobals // replaced only by the test that counts the compilations of a policy load

// Sets are the named sets and the device data that the matchers of A.3.2 read. Which
// definition of a name is effective across layers is decided by the caller (A.2.1); Time is
// that of the document whose rules are matched, because a document's time conditions are
// evaluated in its own zone.
type Sets struct {
	Builtin        *action.Scopes      // the built-in scopes of the device (A.4.1)
	Paths          action.PathContext  // operating system, home directory and environment, for globs
	WorkspaceRoots []string            // the values of ${workspace}, normalised
	Scopes         map[string][]string // custom scopes: name to globs
	Hosts          map[string][]string // host sets: name to host patterns (A.4.2)
	Time           *Time               // zone, freezes and windows; nil is UTC with none

	// guard holds the compiled globs of Scopes[guard]; NewPolicy compiles them once for the
	// matchers of all its layers.
	guard []*action.Glob
	// shared, when set, carries the sets that the first NewMatcher compiled to the next ones,
	// whose Sets may differ in Time only. Bind sets it for one NewPolicy.
	shared *sharedSets
}

// sharedSets are the compiled sets that the matchers of the layers of one policy share.
type sharedSets struct {
	home   string
	scopes map[string][]*action.Glob // nil before the first matcher
	hosts  map[string][]string
}

// Subject is what a when block is matched against: a classified action, the argument words of
// its shell segments and the evaluation time.
type Subject struct {
	Action *action.Action
	// Args holds the words after the effective program of each segment, parallel to
	// Action.Shell.Segments. secruna.action/v1 does not carry them, so the caller supplies
	// them from the same parse and in the same order; when the lengths differ, or Written shows
	// the words of another segment, the argument words are unknown and neither args_match nor
	// args_match_none holds.
	Args [][]string
	// Written holds the effective program word of each segment as written (./ops/deploy where
	// the segment's program is deploy), parallel to Action.Shell.Segments. A program pattern
	// containing "/" is compared with it (A.3.2); when the lengths differ no such pattern holds,
	// and MatchChecked returns ErrArgs where the base name of a segment may satisfy one.
	// A word with an expansion ($X, ./ops/$X) is compared by its text: its value is not known.
	Written []string
	// Now is the evaluation time. With the zero time no time matcher holds.
	Now time.Time
}

// Matcher evaluates the when blocks of A.3.2 against one set of scopes, host sets and time
// data. It is immutable after NewMatcher and safe for concurrent use. A name that no set
// defines is an empty set: nothing is inside it and everything is outside it.
type Matcher struct {
	builtin *action.Scopes
	ctx     action.PathContext
	home    string // the home directory, normalised once by NewMatcher; "" when unresolved
	roots   []string
	scopes  map[string][]*action.Glob
	hosts   map[string][]string
	zone    *time.Location
	freezes map[string][]freeze
	windows map[string]window
	globs   sync.Map // a path glob pattern to its compiled []*action.Glob
}

// NewMatcher compiles the sets: the globs of the custom scopes, the host patterns, the zone,
// the freezes and the windows. It returns no matcher and an error wrapping ErrSets for a set
// it cannot compile, so that a broken policy is refused and never matched in part. Loading
// the zone reads the time zone database and resolving the home directory reads the file
// system once; Match performs no I/O and compiles each path_glob once. Without the built-in
// scopes the matcher is refused: they would be empty, and path_not_in: secrets would hold.
//
// The scope guard is the one built-in scope that Scopes may hold: the compiler embeds the
// protected set of the device in the compiled policy under that name (guard-runtime §10.1).
// Its globs are those of action.NewScopes and are added to the guard scope of Builtin, never
// taken in its place, so an embedded set can only protect more. Any other built-in scope
// name in Scopes is a redefinition and is refused.
func NewMatcher(s Sets) (*Matcher, error) {
	if s.Builtin == nil {
		return nil, fmt.Errorf("%w: no built-in scopes", ErrSets)
	}

	m := &Matcher{builtin: s.Builtin, ctx: s.Paths, roots: s.WorkspaceRoots}

	if s.shared != nil && s.shared.scopes != nil {
		m.home, m.scopes, m.hosts = s.shared.home, s.shared.scopes, s.shared.hosts
	} else if err := m.compileSets(s); err != nil {
		return nil, err
	}

	if s.shared != nil {
		*s.shared = sharedSets{home: m.home, scopes: m.scopes, hosts: m.hosts}
	}

	if err := m.compileTime(s.Time); err != nil {
		return nil, err
	}

	return m, nil
}

// compileSets resolves the home directory and compiles the custom scopes and the host sets.
func (m *Matcher) compileSets(s Sets) error {
	m.scopes, m.hosts = map[string][]*action.Glob{}, map[string][]string{}

	if home, info := action.NormalisePath("~", s.Paths); !info.Unresolved {
		m.home = home
	}

	for name, globs := range s.Scopes {
		if name == action.ScopeGuard {
			guard := s.guard
			if guard == nil {
				var err error
				if guard, err = guardGlobs(globs, s.Paths); err != nil {
					return err
				}
			}

			m.scopes[name] = guard

			continue
		}

		if builtinScope(name) {
			return fmt.Errorf("%w: a built-in scope is redefined", ErrSets)
		}

		m.scopes[name] = []*action.Glob{}

		for _, glob := range globs {
			compiled, err := m.pathGlobs(glob)
			if err != nil {
				return fmt.Errorf("%w: scope glob: %w", ErrSets, err)
			}

			m.scopes[name] = append(m.scopes[name], compiled...)
		}
	}

	for name, patterns := range s.Hosts {
		m.hosts[name] = []string{}

		for _, p := range patterns {
			if !validHostPattern(p) {
				return fmt.Errorf("%w: a host pattern is not a host name, *.domain or a bracketed IPv6 literal", ErrSets)
			}

			m.hosts[name] = append(m.hosts[name], strings.ToLower(p))
		}
	}

	return nil
}

// guardGlobs compiles the globs of an embedded scope guard as action.NewScopes compiles the
// protected set: without a working directory, in the dialect of guard-classification §4.5.
func guardGlobs(globs []string, ctx action.PathContext) ([]*action.Glob, error) {
	ctx.Cwd = ""
	out := make([]*action.Glob, 0, len(globs))

	for _, glob := range globs {
		compiled, err := action.CompileGlob(glob, ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: scope guard: %w", ErrSets, err)
		}

		out = append(out, compiled)
	}

	return out, nil
}

// Match reports whether every matcher of w holds for s (general rule 1: AND across keys, OR
// inside a list). This boolean convenience method requires validated patterns: it returns
// false on compilation errors. Decision-making callers must use MatchChecked and refuse
// evaluation on error; false alone cannot distinguish an invalid rule from a non-match.
func (m *Matcher) Match(w When, s Subject) bool {
	matched, _ := m.MatchChecked(w, s)

	return matched
}

// MatchChecked reports whether every matcher holds, or an error: ErrPattern if a pattern
// cannot be compiled, ErrUndefined if a set name is not defined, ErrSubject if a value that a
// pattern reads is over the cap of SEC-5, ErrArgs if an argument matcher has no argument
// words to read, or if only a program word that is not known decides. All alternatives are
// checked before action fields, so OR, negation and absent fields cannot hide them. Callers
// must refuse policy evaluation on error, regardless of whether the rule allows or blocks an
// action.
func (m *Matcher) MatchChecked(w When, s Subject) (bool, error) {
	if err := checkWhenPatterns(w); err != nil {
		return false, err
	}

	if err := m.checkNames(w); err != nil {
		return false, err
	}

	if overCap(w, s) {
		return false, ErrSubject
	}

	if argsUnknown(w, s) {
		return false, ErrArgs
	}

	var globs []*action.Glob
	for _, pattern := range w.PathGlob {
		if len(pattern) > maxPatternBytes {
			return false, fmt.Errorf("%w: path_glob", ErrPattern)
		}

		compiled, err := m.pathGlobs(pattern)
		if err != nil {
			return false, fmt.Errorf("%w: path_glob", ErrPattern)
		}

		globs = append(globs, compiled...)
	}

	a := s.Action

	if a == nil || !matchCommon(w, a) || !m.matchPaths(w, a, globs) || !m.matchHosts(w, a.Hosts) ||
		!matchMCP(w.MCP, a.MCP) || !m.matchTime(w.Time, s.Now) {
		return false, nil
	}

	if matchShell(w, a.Shell, s) {
		return true, nil
	}

	if a.Shell != nil && len(s.Written) != len(a.Shell.Segments) {
		if w.Program = byBaseName(w.Program); matchShell(w, a.Shell, s) {
			return false, ErrArgs
		}
	}

	return false, nil
}

// byBaseName returns the program patterns with each one that contains "/" widened to a pattern
// for the base name: its last component, or "*" where that has a glob character, which may
// stand for more than the last component of the word.
func byBaseName(patterns OneOrMore) OneOrMore {
	out := slices.Clone(patterns)
	for i, p := range out {
		if slash := strings.LastIndex(p, "/"); slash >= 0 {
			if out[i] = p[slash+1:]; out[i] == "" || strings.ContainsAny(out[i], `*?[]{},\`) {
				out[i] = "*"
			}
		}
	}

	return out
}

func checkWhenPatterns(w When) error {
	mcp := w.MCP
	if mcp == nil {
		mcp = &MCPMatcher{}
	}

	for _, field := range []struct {
		key      string
		patterns []string
		word     bool
	}{
		{"native_tool", w.NativeTool, true},
		{"program", w.Program, true},
		{"subcommand", w.Subcommand, true},
		{"repo", w.Repo, false},
		{"branch", w.Branch, false},
		{"mcp.server", mcp.Server, true},
		{"mcp.tool", mcp.Tool, true},
	} {
		for _, p := range field.patterns {
			if globRegexp(p, field.word) == nil {
				return fmt.Errorf("%w: %s", ErrPattern, field.key)
			}
		}
	}

	if _, ok := compileArgs(w.ArgsMatch); !ok {
		return fmt.Errorf("%w: args_match", ErrPattern)
	}
	if _, ok := compileArgs(w.ArgsMatchNone); !ok {
		return fmt.Errorf("%w: args_match_none", ErrPattern)
	}
	if w.CommandRegex != "" && !matcherRegexCompiles(w.CommandRegex) {
		return fmt.Errorf("%w: command_regex", ErrPattern)
	}
	for _, pattern := range mcp.ArgMatches {
		if !matcherRegexCompiles(pattern) {
			return fmt.Errorf("%w: mcp.arg_matches", ErrPattern)
		}
	}

	return nil
}

// builtinScope reports whether name is one of the built-in scopes of A.4.1.
func builtinScope(name string) bool {
	return slices.Contains([]string{action.ScopeWorkspace, action.ScopeHome, action.ScopeTemp, action.ScopeSecrets, action.ScopeGuard}, name)
}

// checkNames reports a scope, host set, freeze or window of w that the sets do not define.
func (m *Matcher) checkNames(w When) error {
	scope := func(n string) bool { _, ok := m.scopes[n]; return !ok && !builtinScope(n) }
	host := func(n string) bool { _, ok := m.hosts[n]; return !ok }
	freeze := func(n string) bool { _, ok := m.freezes[n]; return !ok }
	window := func(n string) bool { _, ok := m.windows[n]; return !ok }

	t := w.Time
	if t == nil {
		t = &TimeMatcher{}
	}

	if slices.ContainsFunc(w.PathIn, scope) || slices.ContainsFunc(w.PathAnyIn, scope) || slices.ContainsFunc(w.PathNotIn, scope) ||
		slices.ContainsFunc(w.HostIn, host) || slices.ContainsFunc(w.HostAnyIn, host) || slices.ContainsFunc(w.HostNotIn, host) ||
		slices.ContainsFunc(t.InFreeze, freeze) || slices.ContainsFunc(t.Within, window) || slices.ContainsFunc(t.Outside, window) {
		return ErrUndefined
	}

	return nil
}

// overCap reports whether a value that a glob or a regular expression of w reads is longer
// than the cap of SEC-5. Such a value is unknown; its prefix is never matched in its place.
func overCap(w When, s Subject) bool {
	a := s.Action
	if a == nil {
		return false
	}

	long := func(v string) bool { return len(v) > maxSubjectBytes }

	if len(w.NativeTool) > 0 && long(a.NativeTool) || len(w.Repo) > 0 && long(a.Repo.Remote) || len(w.Branch) > 0 && long(a.Repo.Branch) {
		return true
	}

	if sh := a.Shell; sh != nil {
		segment := func(g schema.Segment) bool { return long(g.Program) || long(g.Subcommand) }
		words := func(ws []string) bool { return slices.ContainsFunc(ws, long) }

		if w.CommandRegex != "" && long(sh.Command) ||
			len(w.Program)+len(w.Subcommand) > 0 && (slices.ContainsFunc(sh.Segments, segment) || slices.ContainsFunc(s.Written, long)) ||
			len(w.ArgsMatch)+len(w.ArgsMatchNone) > 0 && slices.ContainsFunc(s.Args, words) {
			return true
		}
	}

	if w.MCP == nil || a.MCP == nil {
		return false
	}

	if len(w.MCP.Server) > 0 && long(a.MCP.Server) || len(w.MCP.Tool) > 0 && long(a.MCP.Tool) {
		return true
	}

	var args map[string]json.RawMessage
	if len(w.MCP.ArgMatches) == 0 || json.Unmarshal(a.MCP.Args, &args) != nil {
		return false
	}

	for key := range w.MCP.ArgMatches {
		var value string
		if json.Unmarshal(args[key], &value) == nil && long(value) {
			return true
		}
	}

	return false
}

// argsUnknown reports whether w has an argument matcher and the argument words of the shell
// command of s are not known: shell data or segments are absent, Args is not parallel to the
// segments, the words belong to other segments, the client cut the command off, or a parser
// refused it.
func argsUnknown(w When, s Subject) bool {
	if len(w.ArgsMatch)+len(w.ArgsMatchNone) == 0 || s.Action == nil {
		return false
	}

	sh := s.Action.Shell
	if sh == nil {
		return s.Action.Kind == "shell"
	}
	// Non-POSIX adapters use "dialect" before the operand pass recovers segments.
	// That marker remains unknown without segments; actual parse errors always refuse.
	parseErr := sh.ParseError != "" && (sh.ParseError != "dialect" || sh.Dialect == "posix" || len(sh.Segments) == 0)

	return len(sh.Segments) == 0 || len(s.Args) != len(sh.Segments) || sh.Truncated != nil && *sh.Truncated || parseErr ||
		misaligned(sh.Segments, s.Written)
}

// misaligned reports whether a written program word names the program of another segment and
// not that of its own, so that the words given for the segments are in another order. A word
// that names no segment proves nothing: it can be quoted, or a marker of the caller.
func misaligned(segs []schema.Segment, written []string) bool {
	if len(written) != len(segs) {
		return false
	}

	for i, word := range written {
		base := word[strings.LastIndexAny(word, `/\`)+1:]
		names := func(seg schema.Segment) bool { return base != "" && strings.EqualFold(base, seg.Program) }

		if !names(segs[i]) && slices.ContainsFunc(segs, names) {
			return true
		}
	}

	return false
}

func matcherRegexCompiles(pattern string) bool {
	if len(pattern) > maxPatternBytes {
		return false
	}

	_, err := compileRegexp(pattern)

	return err == nil
}

// Applies reports whether a team overlay with the selector to applies to a (A.2.2): every
// member present must match. teams matches when the verified membership of the action lists
// one of the teams, repos when the repository identity matches one glob.
func (*Matcher) Applies(to *AppliesTo, a *action.Action) bool {
	switch {
	case a == nil:
		return false
	case to == nil:
		return true
	case len(to.Teams) > 0 && (a.Identity == nil || !slices.ContainsFunc(to.Teams, func(team string) bool {
		return slices.Contains(a.Identity.Teams, team)
	})):
		return false
	}

	return len(to.Repos) == 0 || matchRepo(to.Repos, a.Repo.Remote)
}

// listed reports whether the value is present and one of the list.
func listed(list []string, value string) bool { return value != "" && slices.Contains(list, value) }

// matchCommon holds the matchers on the members that every kind has.
func matchCommon(w When, a *action.Action) bool {
	switch {
	case len(w.Kind) > 0 && !listed(w.Kind, a.Kind),
		len(w.Client) > 0 && !listed(w.Client, a.Client),
		len(w.NativeTool) > 0 && !anyGlob(w.NativeTool, a.NativeTool, true),
		w.SecretsInArgs != nil && !matchSecrets(*w.SecretsInArgs, a.Secrets),
		len(w.Repo) > 0 && !matchRepo(w.Repo, a.Repo.Remote),
		len(w.Branch) > 0 && !anyGlob(w.Branch, a.Repo.Branch, false):
		return false
	case w.Session == nil:
		return true
	}

	return (w.Session.Mode == "" || w.Session.Mode == a.Session.Mode) &&
		(len(w.Session.ClientPermissionMode) == 0 || listed(w.Session.ClientPermissionMode, a.Session.ClientPermission))
}

func matchSecrets(w SecretsInArgs, found []schema.Secret) bool {
	if w.Any {
		return len(found) > 0
	}

	return slices.ContainsFunc(found, func(s schema.Secret) bool { return listed(w.Patterns, s.Pattern) })
}

// matchRepo matches a repository identity host/owner/name against globs in which "*" stops at
// "/". Outside a repository nothing matches; a repository without a remote matches only the
// literal pattern "<local>" (A.2.2, PR-29).
func matchRepo(globs []string, remote string) bool {
	switch remote {
	case "", action.RemoteNone:
		return false
	case action.RemoteLocal:
		return slices.Contains(globs, action.RemoteLocal)
	}

	return anyGlob(globs, remote, false)
}

// matchShell holds the matchers on the shell member. Class, tags and the command line are
// those of the whole command; program, subcommand and the argument matchers go to segments.
func matchShell(w When, sh *schema.ActionShell, s Subject) bool {
	perSegment := len(w.Program)+len(w.Subcommand)+len(w.ArgsMatch)+len(w.ArgsMatchNone) > 0
	if !perSegment && len(w.Class)+len(w.Tags)+len(w.TagsAny)+len(w.TagsNone)+len(w.CommandExact) == 0 && w.CommandRegex == "" {
		return true
	}

	if sh == nil {
		return false
	}

	has := func(tag string) bool { return slices.Contains(sh.Tags, tag) }
	lacks := func(tag string) bool { return !has(tag) }
	exact := func(value string) bool {
		return sh.Command != "" && collapseBlanks(value) == collapseBlanks(sh.Command)
	}

	switch {
	case len(w.Class) > 0 && !listed(w.Class, sh.Class),
		slices.ContainsFunc(w.Tags, lacks),
		len(w.TagsAny) > 0 && !slices.ContainsFunc(w.TagsAny, has),
		slices.ContainsFunc(w.TagsNone, has),
		len(w.CommandExact) > 0 && !slices.ContainsFunc(w.CommandExact, exact),
		w.CommandRegex != "" && !matchRegex(w.CommandRegex, sh.Command):
		return false
	}

	return !perSegment || matchSegments(w, sh.Segments, s)
}

// matchSegments is the segment rule of A.3.2 (PR-9): the rule matches when one segment
// satisfies program, subcommand, args_match and args_match_none together; args_match_none says
// nothing about the other segments of the command. A program pattern containing "/" is
// compared with the program word as written, any other with the base name.
func matchSegments(w When, segs []schema.Segment, s Subject) bool {
	positive, positiveOK := compileArgs(w.ArgsMatch)
	negative, negativeOK := compileArgs(w.ArgsMatchNone)
	if !positiveOK || !negativeOK {
		return false // invalid patterns cannot become true through negation or another alternative
	}

	args := s.Args
	if len(w.ArgsMatch)+len(w.ArgsMatchNone) > 0 && len(args) != len(segs) {
		return false // the argument words are not known
	}

	program := func(i int, seg schema.Segment) bool {
		return slices.ContainsFunc(w.Program, func(glob string) bool {
			if !strings.Contains(glob, "/") {
				return anyGlob([]string{glob}, seg.Program, true)
			}

			return len(s.Written) == len(segs) && anyGlob([]string{glob}, s.Written[i], true)
		})
	}

	for i, seg := range segs {
		if (len(w.Program) == 0 || program(i, seg)) &&
			(len(w.Subcommand) == 0 || anyGlob(w.Subcommand, seg.Subcommand, true)) &&
			(len(w.ArgsMatch) == 0 || argsMatch(positive, args[i])) &&
			(len(w.ArgsMatchNone) == 0 || !argsMatch(negative, args[i])) {
			return true
		}
	}

	return false
}

// compileArgs validates every alternative before matching, so an invalid pattern cannot be
// hidden by OR or inverted by args_match_none. The cap applies to the entire word run.
func compileArgs(patterns []string) ([][]*regexp.Regexp, bool) {
	var compiled [][]*regexp.Regexp

	for _, pattern := range patterns {
		if len(pattern) > maxPatternBytes {
			return nil, false
		}

		var globs []*regexp.Regexp
		for _, word := range strings.Fields(pattern) {
			g := globRegexp(word, true)
			if g == nil {
				return nil, false
			}

			globs = append(globs, g)
		}

		if len(globs) == 0 {
			return nil, false
		}

		compiled = append(compiled, globs)
	}

	return compiled, true
}

// argsMatch reports whether one of the compiled patterns matches the argument words. A
// pattern of n words separated by blanks matches n consecutive words (A9).
func argsMatch(patterns [][]*regexp.Regexp, words []string) bool {
	for _, globs := range patterns {
		for i := 0; i+len(globs) <= len(words); i++ {
			run := true
			for j, g := range globs {
				run = run && g.MatchString(words[i+j])
			}

			if run {
				return true
			}
		}
	}

	return false
}

// collapseBlanks is the normal form of command_exact: the command line trimmed, and every run
// of spaces and tabs outside quotes and not escaped collapsed into one space.
func collapseBlanks(s string) string {
	var b strings.Builder

	quote, escaped, blank := byte(0), false, false

	for i := range len(s) {
		c := s[i]
		if quote == 0 && !escaped && (c == ' ' || c == '\t') {
			blank = true
			continue
		}

		if blank && b.Len() > 0 {
			b.WriteByte(' ')
		}

		blank = false
		b.WriteByte(c)

		switch {
		case escaped:
			escaped = false
		case c == '\\' && quote != '\'':
			escaped = true
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case c == quote:
			quote = 0
		}
	}

	return b.String()
}

// matchMCP holds the mcp.* predicates. The argument values are read from mcp.args, which
// exists on the device only (PR-18): without it arg_equals and arg_matches do not hold.
func matchMCP(w *MCPMatcher, call *schema.ActionMCP) bool {
	switch {
	case w == nil:
		return true
	case call == nil,
		len(w.Server) > 0 && !anyGlob(w.Server, call.Server, true),
		len(w.Tool) > 0 && !anyGlob(w.Tool, call.Tool, true),
		slices.ContainsFunc(w.ArgPresent, func(key string) bool { return !slices.Contains(call.ArgKeys, key) }):
		return false
	case len(w.ArgEquals)+len(w.ArgMatches) == 0:
		return true
	}

	var args map[string]json.RawMessage
	if json.Unmarshal(call.Args, &args) != nil {
		return false
	}

	for key, want := range w.ArgEquals {
		if !scalarEqual(want, args[key]) {
			return false
		}
	}

	for key, pattern := range w.ArgMatches {
		var value string
		if got := args[key]; len(got) == 0 || got[0] != '"' || json.Unmarshal(got, &value) != nil || !matchRegex(pattern, value) {
			return false
		}
	}

	return true
}

// scalarEqual reports whether the JSON value got is the scalar want of a policy: a string, a
// boolean or a number. A number equals a number of the same text or of the same value.
func scalarEqual(want any, got json.RawMessage) bool {
	var value any

	dec := json.NewDecoder(bytes.NewReader(got))
	dec.UseNumber()

	if dec.Decode(&value) != nil {
		return false
	}

	switch w := want.(type) {
	case string:
		g, ok := value.(string)

		return ok && g == w
	case bool:
		g, ok := value.(bool)

		return ok && g == w
	case json.Number:
		g, ok := value.(json.Number)
		a, errA := w.Float64()
		b, errB := g.Float64()

		return ok && (g == w || errA == nil && errB == nil && a == b)
	}

	return false
}

// matchRegex matches an RE2 pattern of a policy, unanchored (general rule 4). A pattern
// longer than 1,024 bytes, one that RE2 refuses, and a subject over 64 KiB match nothing
// (SEC-5); MatchChecked reports such a subject as ErrSubject before.
func matchRegex(pattern, s string) bool {
	if len(pattern) > maxPatternBytes || len(s) > maxSubjectBytes {
		return false
	}

	re, err := compileRegexp(pattern)

	return err == nil && re.MatchString(s)
}

// anyGlob reports whether s is present, at most 64 KiB long, and one of the globs matches
// all of it.
func anyGlob(globs []string, s string, word bool) bool {
	return s != "" && len(s) <= maxSubjectBytes && slices.ContainsFunc(globs, func(glob string) bool {
		re := globRegexp(glob, word)

		return re != nil && re.MatchString(s)
	})
}

// globRegexp translates a glob of general rule 3 into an anchored RE2: "*", "?", "[class]",
// "{a,b}" and "\" as an escape. In a word glob (program, sub-command, argument, tool and
// server) "*", "?" and a class take any character. Otherwise they stop at "/", and "**" as a
// whole segment takes zero or more segments (guard-classification §4.5). A "[" that no "]"
// closes is text. One form is wider than the dialect: "**" at the end of an alternative with
// text after the brace ("{a/**,b}c") still crosses "/". It returns nil for a glob that is too
// long or does not compile.
func globRegexp(glob string, word bool) *regexp.Regexp {
	if len(glob) > maxPatternBytes {
		return nil
	}

	var b strings.Builder

	b.WriteString(`^(?s:`)

	first := true    // glob[i] begins a segment
	var opens []bool // for each open brace, whether it begins a segment

	// whole reports whether rest begins with "**" that ends its segment.
	whole := func(rest string) bool {
		after, ok := strings.CutPrefix(rest, "**")

		return ok && (after == "" || after[0] == '/' || len(opens) > 0 && (after[0] == ',' || after[0] == '}'))
	}

	for i := 0; i < len(glob); i++ {
		rest, begins := glob[i:], first
		first = false

		switch c := glob[i]; {
		case c == '\\' && i+1 < len(glob):
			i++
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		case !word && begins && strings.HasPrefix(rest, "**/"):
			b.WriteString(`(?:.*/)?`)
			i += 2
			first = true
		case !word && begins && whole(rest):
			b.WriteString(`.*`)
			i++
		case !word && strings.HasPrefix(rest, "/**/**") && whole(rest[4:]):
			i += 2 // the same as one "/**"
		case !word && c == '/' && whole(rest[1:]) && !strings.HasPrefix(rest, "/**/"):
			b.WriteString(`(?:/.*)?`)
			i += 2
		case c == '*' && word:
			b.WriteString(`.*`)
		case c == '*':
			b.WriteString(`[^/]*`)
		case c == '?' && word:
			b.WriteString(`.`)
		case c == '?':
			b.WriteString(`[^/]`)
		case c == '[':
			class, size := globClass(rest, word)
			if size == 0 {
				return nil
			}

			b.WriteString(class)
			i += size - 1
		case c == '{':
			opens, first = append(opens, begins), begins
			b.WriteString(`(?:`)
		case c == ',' && len(opens) > 0:
			first = opens[len(opens)-1]
			b.WriteByte('|')
		case c == '}' && len(opens) > 0:
			opens = opens[:len(opens)-1]
			b.WriteByte(')')
		default:
			first = c == '/'
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}

	b.WriteString(`)$`)

	re, err := compileRegexp(b.String())
	if err != nil || len(opens) > 0 {
		return nil
	}

	return re
}

// globClass translates the class that glob begins with into RE2 and returns the length of the
// class. "^" or "!" negates it, "\" escapes a member. Outside a word glob no class matches "/":
// a negated one has it as a member, any other has it taken out of its ranges. A "[" that no "]"
// closes and "[]" are text; a negation of nothing is malformed and has the length 0.
func globClass(glob string, word bool) (string, int) {
	i, class, slash := 1, "[", !word
	if i < len(glob) && (glob[i] == '^' || glob[i] == '!') {
		i, class, slash = 2, "[^", false

		if !word {
			class += "/"
		}
	}

	member := func() (rune, bool) {
		if i < len(glob) && glob[i] == '\\' {
			i++
		}

		r, size := utf8.DecodeRuneInString(glob[i:])
		i += size

		return r, size > 0
	}

	members := ""

	for begin := i; i < len(glob); {
		if glob[i] == ']' {
			switch {
			case i == begin && i == 1:
				return `\[`, 1
			case i == begin:
				return "", 0
			case members == "": // only "/" was listed: match nothing
				return `[^\x{0}-\x{10ffff}]`, i + 1
			}

			return class + members + "]", i + 1
		}

		lo, ok := member()
		hi := lo

		if ok && i+1 < len(glob) && glob[i] == '-' && glob[i+1] != ']' {
			i++
			hi, ok = member()
		}

		if !ok {
			break
		}

		if slash && lo <= '/' && '/' <= hi {
			if lo < '/' {
				members += fmt.Sprintf(`\x{%x}-\x{%x}`, lo, '/'-1)
			}

			if lo = '/' + 1; lo > hi {
				continue
			}
		}

		members += fmt.Sprintf(`\x{%x}-\x{%x}`, lo, hi)
	}

	return `\[`, 1
}
