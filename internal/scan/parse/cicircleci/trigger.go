// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cicircleci

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// The trigger class of a job comes from what the file says about it:
//
//   - a workflow with a schedule under triggers runs only on that schedule, never for a pull request: schedule,
//     trusted;
//   - a job with a tag filter runs for pushed tags, which only a member can push: tag, trusted;
//   - a job runs for pushed branches unless its filter ignores all of them. Whether a pull request from a fork
//     starts such a pipeline (as branch pull/<number>) is a project setting, not in the file: push is Unknown,
//     unless a filter or a workflow condition names the pull/ branches (fork) or a filter provably lets none of
//     them through (trusted): every pull/<number> is checked, not a sample.
//
// Conditions are not evaluated: one that excludes pull/ branches names them.
const (
	// forkPrefix starts the branch name pull/<number> of a pull request from a fork.
	forkPrefix = "pull/"
	// maxPatterns and maxPatternBytes bound the filter patterns compiled.
	maxPatterns, maxPatternBytes = 32, 1024
	// maxProgInsts bounds a compiled filter, maxForkStates the states of one
	// search and maxFilterWork the instructions all searches of a file visit;
	// past a bound the trust stays Unknown.
	maxProgInsts, maxForkStates, maxFilterWork = 4096, 1024, 4_000_000
)

// facts are the properties of a workflow that its jobs inherit: it has a
// schedule trigger, a when or unless condition, one that names pull/ branches.
type facts struct{ schedule, conditional, fork bool }

func workflowFacts(w *parse.YAMLValue) facts {
	when, unless := member(w, "when"), member(w, "unless")
	f := facts{conditional: when != nil || unless != nil, fork: namesPull(when) || namesPull(unless)}
	if triggers := member(w, "triggers"); triggers != nil {
		for _, e := range triggers.Elems {
			f.schedule = f.schedule || member(e, "schedule") != nil
		}
	}
	return f
}

// namesPull reports whether a text of the subtree names the pull/ branches.
func namesPull(v *parse.YAMLValue) bool {
	if v == nil || (len(v.Text) <= maxPatternBytes && explicitPull(v.Text)) {
		return v != nil
	}
	return slices.ContainsFunc(v.Elems, namesPull) ||
		slices.ContainsFunc(v.Members, func(m parse.YAMLMember) bool { return namesPull(m.Value) })
}

func explicitPull(s string) bool { return strings.Contains(strings.ReplaceAll(s, `\/`, "/"), "pull/") }

// trigger returns one trigger and adds it to those of the pipeline.
func (l *loader) trigger(name, trust string, at model.Loc) model.Value {
	t := model.CITrigger(name, trust, at)
	if key := name + "|" + trust; !l.seen[key] {
		l.seen[key] = true
		l.triggers = append(l.triggers, t)
	}
	return t
}

func (l *loader) jobTriggers(f facts, filters *parse.YAMLValue, at model.Loc) model.Value {
	if f.schedule {
		return model.NewList([]model.Value{l.trigger("schedule", model.CITrusted, at)}, at)
	}
	var out []model.Value
	branches, tags := member(filters, "branches"), member(filters, "tags")
	if !ignoresAll(branches) {
		trust := l.branchTrust(branches)
		if f.fork {
			trust = model.CIFork
		}
		out = append(out, l.trigger("push", trust, at))
	}
	if (member(tags, "only") != nil || member(tags, "ignore") != nil) && !ignoresAll(tags) {
		out = append(out, l.trigger("tag", model.CITrusted, at))
	}
	return model.NewList(out, at)
}

// patterns returns the names and regular expressions of only or ignore;
// ok is false when they are not all plain strings or are too many.
func patterns(v *parse.YAMLValue) (out []string, ok bool) {
	elems := []*parse.YAMLValue{v}
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return nil, true
	case v.Kind == parse.YAMLSeq:
		elems = v.Elems
	}
	if len(elems) > maxPatterns {
		return nil, false
	}
	for _, e := range elems {
		if e.Kind != parse.YAMLString || strings.Contains(e.Text, "<<") || len(e.Text) > maxPatternBytes {
			return nil, false
		}
		out = append(out, e.Text)
	}
	return out, true
}

// ignoresAll reports whether a branch or tag filter ignores every name.
func ignoresAll(filter *parse.YAMLValue) bool {
	ignore, _ := patterns(member(filter, "ignore"))
	return slices.Contains(ignore, "/.*/") || slices.Contains(ignore, "/.+/")
}

// branchTrust is the trust of the push trigger under a branch filter, ""
// (Unknown) unless the filter decides it: fork when only names the pull/
// branches, trusted when the search below proves that no pull/<number> branch
// passes the filter.
func (l *loader) branchTrust(branches *parse.YAMLValue) string {
	only, okOnly := patterns(member(branches, "only"))
	ignore, okIgnore := patterns(member(branches, "ignore"))
	switch {
	case !okOnly || !okIgnore || len(only)+len(ignore) == 0:
		return ""
	case slices.ContainsFunc(only, explicitPull):
		return model.CIFork
	}
	key := strings.Join(only, "\x00") + "\x01" + strings.Join(ignore, "\x00")
	if trust, ok := l.branchTrusts[key]; ok {
		return trust
	}
	trust := ""
	if passes, known := l.forkPasses(only, ignore); known && !passes {
		trust = model.CITrusted
	}
	l.branchTrusts[key] = trust
	return trust
}

// compile returns the program that matches a whole branch name against any
// of the patterns: one between slashes is a regular expression, any other a
// name. Each is parsed on its own, so that one cannot reach into another.
// ok is false when one does not compile here or the program is too large.
func compile(ps []string) (prog *syntax.Prog, ok bool) {
	if len(ps) == 0 {
		return nil, true
	}
	union := &syntax.Regexp{Op: syntax.OpAlternate}
	for _, p := range ps {
		expr := regexp.QuoteMeta(p)
		if len(p) >= 2 && strings.HasPrefix(p, "/") && strings.HasSuffix(p, "/") {
			expr = p[1 : len(p)-1]
		}
		re, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return nil, false
		}
		union.Sub = append(union.Sub, re)
	}
	prog, err := syntax.Compile(union.Simplify())
	return prog, err == nil && len(prog.Inst) <= maxProgInsts
}

// forkState is a point of the search: q characters of a fork branch name
// read (q = len(forkPrefix)+1 after one digit or more), and the pending
// instructions of the only and the ignore programs.
type forkState struct {
	q            int
	only, ignore []uint32
}

func (s forkState) key() string {
	b := strconv.AppendInt(nil, int64(s.q), 10)
	for _, set := range [][]uint32{s.only, s.ignore} {
		b = append(b, '|')
		for _, pc := range set {
			b = strconv.AppendUint(append(b, ','), uint64(pc), 10)
		}
	}
	return string(b)
}

// forkPasses reports whether some fork branch pull/<n> (n without a leading
// zero) passes the filter: it matches only (when given) and not ignore. The
// search runs both programs on every such name at once, digit by digit,
// until no new state appears; known is false when it exceeds its budget.
func (l *loader) forkPasses(only, ignore []string) (passes, known bool) {
	onlyProg, ok1 := compile(only)
	ignoreProg, ok2 := compile(ignore)
	if !ok1 || !ok2 {
		return false, false
	}
	start := func(p *syntax.Prog) []uint32 {
		if p == nil {
			return nil
		}
		return []uint32{uint32(p.Start)} //nolint:gosec // G115: an instruction index, at most maxProgInsts.
	}
	queue := []forkState{{0, start(onlyProg), start(ignoreProg)}}
	seen := map[string]bool{}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		key := s.key()
		if seen[key] {
			continue
		}
		if seen[key] = true; len(seen) > maxForkStates {
			return false, false
		}
		before := forkBefore(s.q)
		if s.q > len(forkPrefix) && (onlyProg == nil || l.accepts(onlyProg, s.only, before)) && (ignoreProg == nil || !l.accepts(ignoreProg, s.ignore, before)) {
			return true, true
		}
		if onlyProg != nil && len(s.only) == 0 {
			continue // no longer name can match only
		}
		for _, c := range forkNext(s.q) {
			next := forkState{min(s.q+1, len(forkPrefix)+1), nil, nil}
			if onlyProg != nil {
				next.only = l.advance(onlyProg, s.only, before, c)
			}
			if ignoreProg != nil {
				next.ignore = l.advance(ignoreProg, s.ignore, before, c)
			}
			queue = append(queue, next)
		}
		if l.filterWork > maxFilterWork {
			return false, false
		}
	}
	return false, true
}

// forkBefore is the last character read in state q, -1 at the start; every
// digit gives the same context to the empty-width assertions.
func forkBefore(q int) rune {
	switch {
	case q == 0:
		return -1
	case q <= len(forkPrefix):
		return rune(forkPrefix[q-1])
	}
	return '0'
}

// forkNext lists the characters that continue a fork branch name in state q.
func forkNext(q int) []rune {
	switch {
	case q < len(forkPrefix):
		return []rune{rune(forkPrefix[q])}
	case q == len(forkPrefix):
		return []rune("123456789")
	}
	return []rune("0123456789")
}

// closure follows the instructions that read no character from the pending
// ones, between the characters before and after; it returns the instructions
// that read a character or match.
func (l *loader) closure(p *syntax.Prog, pending []uint32, before, after rune) []uint32 {
	op := syntax.EmptyOpContext(before, after)
	var out []uint32
	visited := map[uint32]bool{}
	stack := slices.Clone(pending)
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[pc] {
			continue
		}
		visited[pc] = true
		l.filterWork++
		switch i := &p.Inst[pc]; i.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, i.Out, i.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, i.Out)
		case syntax.InstEmptyWidth:
			// Widen op rather than narrow Arg: stray high bits in Arg block the path.
			if i.Arg&^uint32(op) == 0 {
				stack = append(stack, i.Out)
			}
		case syntax.InstFail:
		case syntax.InstMatch, syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			out = append(out, pc)
		default:
			out = append(out, pc)
		}
	}
	return out
}

// advance returns the pending instructions after reading c.
func (l *loader) advance(p *syntax.Prog, pending []uint32, before, c rune) []uint32 {
	var next []uint32
	for _, pc := range l.closure(p, pending, before, c) {
		if i := &p.Inst[pc]; i.Op != syntax.InstMatch && i.MatchRune(c) {
			next = append(next, i.Out)
		}
	}
	slices.Sort(next)
	return slices.Compact(next)
}

// accepts reports whether the name read so far matches as a whole.
func (l *loader) accepts(p *syntax.Prog, pending []uint32, before rune) bool {
	return slices.ContainsFunc(l.closure(p, pending, before, -1), func(pc uint32) bool { return p.Inst[pc].Op == syntax.InstMatch })
}
