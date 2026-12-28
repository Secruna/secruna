// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"cmp"
	"errors"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// TagSelfModify marks a write to agent configuration, a shell profile or a
// file of scope guard (guard-classification §6.6 rule 2.6).
const TagSelfModify = "self_modify"

// DialectPOSIX is the only dialect Classify reads (§6.1).
const DialectPOSIX = "posix"

// Classification is the classification of a command line (§1, §6.6): the type
// the design names Result. ClassifyCommand holds that name until the two entry
// points are joined.
type Classification struct {
	// Class is the most severe class of any segment at any depth. It is
	// ClassUnknown when the command was not parsed or has no segment.
	Class Class
	// Tags is the union of the segment tags, sorted.
	Tags []string
	// Segments are the segments in source order, the segments of a shell body
	// after their shell.
	Segments []SegmentResult
	// Programs are the effective programs, sorted and unique.
	Programs []string
	Dialect  string
	// ParseError is empty, "syntax", "limit:<name>" (LimitError.Limit),
	// "table" when the built-in table did not load, or "alignment" when the
	// segments could not be placed in the syntax tree. With any of them the
	// result is ClassUnknown with TagIndirection (§6.9) and has no segments.
	ParseError string
}

// SegmentResult is the classification of one segment after unwrapping.
type SegmentResult struct {
	Program    string // the effective program
	Subcommand string // the sub-command words of the matched entry
	Class      Class
	Tags       []string // sorted
	// Rule is the id of the table entry, "default:<program>", "read_program",
	// "directory", "assignment" or "form:<form>"; empty for an unknown program.
	Rule string
	// Cwd is the tracked working directory the segment runs in; empty when
	// unresolved (§4.2 step 4).
	Cwd      string
	Wrappers []string
	Depth    int
	Paths    []PathRef
}

func maxClass(a, b Class) Class {
	if rank(a) < 0 {
		a = ClassUnknown
	}
	if rank(b) < 0 {
		b = ClassUnknown
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// scopeClassifier holds what one Classify call shares between its segments.
type scopeClassifier struct {
	t      *Table
	sc     *Scope
	out    []SegmentResult
	checks int  // existence checks made, at most MaxExistChecks
	cdpath bool // the command names CDPATH: a relative cd may go anywhere
	// excepted says that the last segment is echo, printf, test, [ or an
	// assignment with a substitution in its words (§6.2).
	excepted bool
}

// Classify classifies a POSIX shell command line (§6.6): every segment gets
// the class of its table entry, raised by the rules of §6.6 rule 2 in the
// order given there; the command gets the maximum class and the union of the
// tags. ext is the table to use, the built-in table when nil. Classify fails
// closed: a command that does not parse, exceeds a limit or is empty is
// ClassUnknown, never read or local.
//
// The dns_programs row, the detectors gh_api and az_devops_invoke, a literal
// here-document or here-string fed to a shell, the substitution exception of
// §6.2 and the body of cmd /c are applied with the logic of NetworkCommand,
// ClassifyCommand and ClassifyDialect (project decision). The two entry points
// differ in one way: the detectors only raise in both, and Classify alone
// then lowers two calls to read, an az devops invoke that only reads (azReads)
// and a gh api Actions read without a write marker (ghReads). NetworkCommand
// keeps the class of the entry for them, unknown and publish.
//
// Not applied yet: interpreters beyond unknown and their inline detectors,
// function calls, decode pipelines and host extraction (§6.3 step 5, §6.4,
// §6.5, §7). The policy classify: entries of an extended table (§6.8) are
// applied through MatchPolicy.
func Classify(cmd string, sc Scope, ext *Table) Classification {
	return classifyWith(cmd, sc, ext, Builtin, unwrapTree)
}

// classifyWith keeps load and parse failures injectable without mutable
// globals. Production always supplies Builtin and unwrapTree.
func classifyWith(cmd string, sc Scope, ext *Table, load func() (*Table, error), unwrap func(string, bool) ([]Effective, *syntax.File, error)) Classification {
	res := Classification{Class: ClassUnknown, Dialect: DialectPOSIX}
	fail := func(kind string) Classification {
		res.Tags, res.ParseError = []string{TagIndirection}, kind
		return res
	}
	if ext == nil {
		var err error
		if ext, err = load(); err != nil {
			return fail("table")
		}
	}
	effs, tree, err := unwrap(cmd, true)
	if err != nil {
		var le *LimitError
		if errors.As(err, &le) {
			return fail("limit:" + le.Limit)
		}
		return fail("syntax")
	}
	st := cwdState{dir: sc.Cwd}
	if st.dir == "" && len(sc.Roots) > 0 {
		st.dir = sc.Roots[0]
	}
	c := scopeClassifier{t: ext, sc: &sc, cdpath: mentions(cmd, effs, "CDPATH")}
	if !c.level(tree, effs, []cwdState{st}) {
		return fail("alignment")
	}
	if len(c.out) == 0 {
		return res
	}
	res.Class, res.Segments = ClassRead, c.out
	for _, s := range c.out {
		res.Class = maxClass(res.Class, s.Class)
		res.Tags = append(res.Tags, s.Tags...)
		res.Programs = append(res.Programs, s.Program)
	}
	res.Tags, res.Programs = sortedSet(res.Tags), sortedSet(res.Programs)
	return res
}

// level classifies effs, the effective segments of the command whose syntax
// tree is tree, from the working directories cur on (§4.2 step 4). A cd may fail or not run: after a segment
// the shell may be in any directory it was in before or moved to, except that
// the rest of an && chain runs only after success and of an || chain only
// after failure; a loop that changes directory leaves it unresolved. It
// reports false when the segments do not line up with the syntax tree.
func (c *scopeClassifier) level(tree *syntax.File, effs []Effective, cur []cwdState) bool {
	events := treeEvents(tree)
	// A frame of evSave (a substitution included) holds the states to restore,
	// one of evOpen the states that left the chain. For a substitution it also
	// holds the segment whose word has it and where its own segments start.
	type frame struct {
		kind         int8
		states       []cwdState
		owner, start int
	}
	opener := map[int8]int8{evRestore: evSave, evClose: evOpen, evLoopEnd: evLoop}
	var frames []frame
	i, owner := 0, -1 // owner: the last segment, when it is excepted
	for k, ev := range events {
		switch ev {
		case evSave, evSubst, evOpen, evLoop:
			f := frame{kind: ev, owner: -1, start: len(c.out)}
			switch {
			case ev == evSubst:
				f.kind, f.states, f.owner = evSave, cur, owner
			case ev == evSave:
				f.states = cur
			case ev == evLoop && c.loopMovesDir(events[k:], effs[i:]):
				cur = joinStates(cur, []cwdState{{}})
			}
			frames = append(frames, f)
		case evRestore, evClose, evLoopEnd:
			n := len(frames)
			if n == 0 || frames[n-1].kind != opener[ev] {
				return false
			}
			switch f := frames[n-1]; ev {
			case evRestore:
				cur = f.states
				if owner = f.owner; owner >= 0 {
					c.substituted(owner, f.start)
				}
			case evClose:
				cur = joinStates(cur, f.states)
			}
			frames = frames[:n-1]
		default:
			n := len(frames)
			if i == len(effs) || ev != evSegment && (n == 0 || frames[n-1].kind != evOpen) {
				return false
			}
			owner = len(c.out)
			succ, ok := c.segment(&effs[i], cur)
			if !ok {
				return false
			}
			if !c.excepted {
				owner = -1
			}
			i++
			switch ev {
			case evSegment:
				cur = joinStates(cur, succ)
			case evAnd: // a failure leaves the chain
				frames[n-1].states, cur = joinStates(frames[n-1].states, cur), joinStates(succ)
			case evOr: // a success leaves the chain
				frames[n-1].states = joinStates(frames[n-1].states, succ)
			}
		}
	}
	return i == len(effs) && len(frames) == 0
}

// substituted ends the exception of §6.2 for the segment at owner when a
// command of one of its substitutions, the segments from start on, is not
// read or reaches the network: the segment is then unknown + indirection.
func (c *scopeClassifier) substituted(owner, start int) {
	if slices.ContainsFunc(c.out[start:], func(in SegmentResult) bool {
		return in.Class != ClassRead || slices.Contains(in.Tags, TagNetwork)
	}) {
		o := &c.out[owner]
		o.Class, o.Tags = maxClass(o.Class, ClassUnknown), sortedSet(append(slices.Clone(o.Tags), TagIndirection))
	}
}

// loopMovesDir reports whether a directory program is among the segments of
// the loop that events begins with; effs are the segments from there on.
func (c *scopeClassifier) loopMovesDir(events []int8, effs []Effective) bool {
	depth, n := 0, 0
	for _, ev := range events {
		switch ev {
		case evLoop:
			depth++
		case evLoopEnd:
			depth--
		case evSegment, evAnd, evOr:
			if n < len(effs) && slices.Contains(c.t.DirectoryPrograms, effs[n].Program) {
				return true
			}
			n++
		}
		if depth == 0 {
			return false
		}
	}
	return true // the loop does not end: fail closed
}

// mentions reports whether name is in the command or, after quote removal,
// in a word of a segment at any depth.
func mentions(cmd string, effs []Effective, name string) bool {
	if strings.Contains(cmd, name) {
		return true
	}
	has := func(w string) bool { return strings.Contains(w, name) }
	for _, e := range effs {
		if has(e.Program) || has(e.Source.Program) || slices.ContainsFunc(e.Args, has) || slices.ContainsFunc(e.Source.Args, has) ||
			slices.ContainsFunc(e.Source.Assigns, func(a Assign) bool { return has(a.Name) }) || mentions("", e.Inner, name) {
			return true
		}
	}
	return false
}

// segment classifies one effective segment in each working directory of pre
// and merges the results: the most severe class, every tag and every path.
// Cwd is set only when there is one directory. The segments of its body run
// in a process of their own. It returns the directories after success.
func (c *scopeClassifier) segment(e *Effective, pre []cwdState) ([]cwdState, bool) {
	if len(pre) == 0 {
		pre = []cwdState{{}}
	}
	var res SegmentResult
	succ := make([]cwdState, 0, len(pre))
	for k, st := range pre {
		s := segState{c: c, e: e, dir: st.dir, tags: slices.Clone(e.Tags)}
		s.res = SegmentResult{Program: e.Program, Cwd: st.dir, Wrappers: e.Wrappers, Depth: e.Depth}
		s.redirections()
		base, next := ClassUnknown, cwdState{st.dir, slices.Clone(st.stack)}
		switch {
		case e.Form == FormQuery || e.Form == FormVersion:
			base, s.res.Rule = ClassRead, "form:"+string(e.Form)
		case e.Form != FormPlain: // shells and interpreters: at least unknown (§6.4)
			s.res.Rule = "form:" + string(e.Form)
		case isLocalPath(e.Word): // a repository file (./ls): its base name's entry, at least unknown
			base = maxClass(s.table(), ClassUnknown)
		case e.Program == ProgramNone:
			base, s.res.Rule = ClassRead, "assignment"
		case slices.Contains(c.t.DirectoryPrograms, e.Program):
			base, s.res.Rule = ClassRead, "directory"
			s.chdir(&next)
		default:
			base = s.table()
		}
		s.raise(base)
		succ = append(succ, next)
		if k == 0 {
			res, res.Tags = s.res, s.tags
			continue
		}
		res.Class, res.Tags, res.Paths = maxClass(res.Class, s.res.Class), append(res.Tags, s.tags...), append(res.Paths, s.res.Paths...)
	}
	if len(pre) > 1 {
		res.Cwd = ""
	}
	// The bodies below have segments of their own, which set c.excepted.
	excepted := c.excepted
	defer func() { c.excepted = excepted }()
	if text, ok := cmdBody(e.Program, e.Args); ok { // §6.10: the pieces of a cmd /c body
		d := dialectRun{t: c.t}
		v := d.run(text, true, e.Depth+1)
		res.Class, res.Tags = maxClass(maxClass(res.Class, ClassUnknown), v.class), append(res.Tags, TagIndirection)
		res.Tags = append(res.Tags, v.tags...)
	}
	res.Tags = sortedSet(res.Tags)
	seen := make(map[PathRef]bool, len(res.Paths)) // a set keeps the removal of repeats linear
	res.Paths = slices.DeleteFunc(res.Paths, func(p PathRef) bool {
		n := len(seen)
		seen[p] = true
		return len(seen) == n
	})
	c.out = append(c.out, res)
	inner, tree, ok := e.Inner, (*syntax.File)(nil), true
	switch {
	case len(inner) > 0:
		_, tree, ok = bodyTree(*e)
	case e.Form == FormShellStdin: // §6.4: a literal here-document or here-string is the body
		u := unwrapper{}
		if inner, tree, _ = u.tree(stdinBody(e.Source.Redirs), e.Depth+1); len(inner) == 0 {
			return succ, true // no body, or one that cannot be read: the shell segment is unknown already
		}
	default:
		return succ, true
	}
	dirs := make([]cwdState, 0, len(pre))
	for _, st := range pre {
		dirs = append(dirs, cwdState{dir: st.dir})
	}
	return succ, ok && c.level(tree, inner, joinStates(dirs))
}

// stdinBody returns the literal here-document or here-string that a shell
// with the redirections rs reads as its commands: the last one on descriptor
// 0, the default, or on a descriptor that is duplicated to it (3<<A 0<&3). A
// later file or a body with an expansion does not drop an earlier body: its
// commands can only raise the result.
func stdinBody(rs []Redir) string {
	descriptor := func(s string) string { return strings.TrimLeft(s, "0") } // "" is descriptor 0
	bodies := map[string]string{}
	for _, r := range rs {
		fd, body := descriptor(r.Fd), r.Body
		if r.Op == "<&" {
			body = bodies[descriptor(strings.TrimSuffix(r.Target, "-"))]
		}
		if body != "" {
			bodies[fd] = body
		}
	}
	return bodies[""]
}

// segState is one segment while it is classified.
type segState struct {
	c    *scopeClassifier
	e    *Effective
	res  SegmentResult
	dir  string // the directory relative paths are joined to
	tags []string
	args []string  // e.Args without repeats, once distinctArgs made it
	row  *progRow  // the table row of the program, when it has one
	ent  *entryRow // the entry that matched
	p    parsed    // the words after the sub-command of ent
	// added holds the normalised path of every (word, op, source, dir) that
	// add recorded: a repeat adds the same PathRef, which segment drops
	// anyway, so it is neither normalised nor stored again (64 KiB inputs).
	added map[[4]string]string
}

// distinctArgs returns the words of the segment without repeats, for the
// tests that hold when one word has a property.
func (s *segState) distinctArgs() []string {
	if s.args == nil {
		s.args = distinct(s.e.Args)
	}
	return s.args
}

// add records a path and returns its normalised form, empty when unresolved.
func (s *segState) add(word, op, source string) string {
	key := [4]string{word, op, source, s.dir}
	if p, ok := s.added[key]; ok {
		return p
	}
	ref := PathRef{Op: op, Source: source}
	if p, exists, ok := s.c.sc.normalise(word, s.dir); ok {
		ref.Path, ref.Exists = p, exists
	}
	if s.added == nil {
		n := len(s.distinctArgs()) + len(s.e.Source.Redirs)
		s.added, s.res.Paths = make(map[[4]string]string, n), slices.Grow(s.res.Paths, n)
	}
	s.res.Paths = append(s.res.Paths, ref)
	s.added[key] = ref.Path
	return ref.Path
}

// redirections records the targets of §4.1: a file written or read. Here
// documents, descriptor duplications and the device files are no path.
func (s *segState) redirections() {
	for _, r := range s.e.Source.Redirs {
		op := OpWrite
		switch r.Op {
		case "<":
			op = OpRead
		case ">", ">>", ">|", "&>", "&>>", "<>":
		case ">&": // >&2 and >&- duplicate or close; >&file writes
			if strings.Trim(r.Target, "0123456789-") == "" {
				continue
			}
		default:
			continue
		}
		switch r.Target {
		case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty":
		default:
			s.add(r.Target, op, SourceRedirect)
		}
	}
}

// chdir records the target of cd, pushd or popd and moves the tracked
// directory. cd without a word goes home; cd -, pushd without a word, popd on
// an empty stack, an unresolved target and, when the command names CDPATH, a
// relative target without a leading ./ or ../ leave it unresolved.
func (s *segState) chdir(st *cwdState) {
	// Stack rotations and indexed removals are not modelled. Forget the
	// stack as well: a later popd must not restore a stale entry.
	if s.e.Program == "popd" && len(s.e.Args) > 0 || s.e.Program == "pushd" && slices.ContainsFunc(s.e.Args, func(a string) bool {
		return len(a) > 1 && (a[0] == '+' || a[0] == '-') && a != "--"
	}) {
		s.res.Paths = append(s.res.Paths, PathRef{Op: OpRead, Source: SourceCd})
		*st = cwdState{}
		return
	}
	target, has := "", false
	for _, a := range s.e.Args {
		if a == "-" || !strings.HasPrefix(a, "-") {
			target, has = a, true
			break
		}
	}
	n := len(st.stack)
	switch {
	case s.e.Program == "popd" && n > 0:
		st.dir, st.stack = st.stack[n-1], st.stack[:n-1]
	case s.e.Program == "cd" && !has:
		st.dir = s.add("~", OpRead, SourceCd)
	case s.e.Program == "popd" || !has || target == "-":
		s.res.Paths = append(s.res.Paths, PathRef{Op: OpRead, Source: SourceCd})
		st.dir = ""
	default:
		if s.e.Program == "pushd" {
			st.stack = append(st.stack, st.dir)
		}
		if s.c.cdpath && target != "." && target != ".." && !strings.HasPrefix(target, "./") &&
			!strings.HasPrefix(target, "../") && !strings.ContainsAny(target[:1], "/~$") { // CDPATH is searched first
			s.res.Paths = append(s.res.Paths, PathRef{Op: OpRead, Source: SourceCd})
			st.dir = ""
			return
		}
		st.dir = s.add(target, OpRead, SourceCd)
	}
}

// table gives the segment the class of its table entry, or of the read
// programs, and records the paths the entry names (§4.1). The class is the
// entry's own: the write options are weighed by the write rule, with the
// scope.
//
// A policy classify entry (§6.8) changes only the class and the rule: the
// paths, detectors and raise rules of the built-in entry still apply, and the
// downgrade check is made again against the built-in class after the
// detectors, so that an entry cannot lower a class a detector raised.
func (s *segState) table() Class {
	t, e := s.c.t, s.e
	m, matched, mp := t.matchEntry(e.Program, e.Args)
	class := s.builtin(m, matched, mp)
	if len(t.policyRows()) == 0 { // MatchPolicy would match the built-in entries once more
		return class
	}
	pm := t.MatchPolicy(cmp.Or(e.Word, e.Program), e.Args)
	id, rejected := strings.CutPrefix(pm.Rule, rejectedPrefix)
	rest, isPolicy := strings.CutPrefix(id, policyRowPrefix)
	if !isPolicy {
		return class
	}
	for _, tag := range pm.Tags {
		if !slices.Contains(s.tags, tag) {
			s.tags = append(s.tags, tag)
		}
	}
	layer, _, _ := strings.Cut(rest, "/")
	if rejected || classRank(pm.Class) < classRank(class) && classRank(class) >= classRank(ClassPublish) &&
		!t.DowngradeAllowed(m.Rule, layer) {
		s.res.Rule = rejectedPrefix + id
		return class
	}
	if m.Rule == "" && s.res.Rule == "" { // a program the table does not know: its operands may be paths
		for _, w := range e.Args {
			if looksLikePath(w) {
				s.add(w, OpRead, SourceArg)
			}
		}
	}
	s.res.Rule, s.res.Subcommand = id, cmp.Or(s.res.Subcommand, pm.Subcommand)
	return pm.Class
}

// builtin is table without the policy entries: the class of the built-in
// entry m, after the detectors. matched and mp are the entry and the split of
// the words that matchEntry returned with m.
func (s *segState) builtin(m EntryMatch, matched *entryRow, mp parsed) Class {
	t, e := s.c.t, s.e
	s.res.Rule, s.res.Subcommand, s.tags = m.Rule, m.Subcommand, append(s.tags, m.Tags...)
	if m.Cwd != "" { // git -C dir: the segment runs there
		s.dir = s.add(m.Cwd, OpRead, SourceOption)
	}
	if m.Rule == "" {
		class, dns := t.dnsClass(e.Program)
		switch {
		case dns: // dig, nslookup: read + network
			s.res.Rule, s.tags = ruleDNS, append(s.tags, TagNetwork)
		case slices.Contains(t.ReadPrograms.Programs, e.Program):
			class, s.res.Rule = ClassRead, "read_program"
		default:
			return ClassUnknown
		}
		s.readProgram()
		return class
	}
	if s.row = t.byName[e.Program]; s.row == nil { // a row named by a prefix, as MatchEntry finds it
		for _, r := range t.patterns {
			if strings.HasPrefix(e.Program, strings.TrimSuffix(r.Program, "*")) {
				s.row = r
				break
			}
		}
	}
	if s.row != nil {
		for _, ent := range slices.Concat(s.row.ExtraEntries, s.row.base.Entries) {
			if ent.ID == m.Rule {
				s.ent = ent
			}
		}
	}
	if s.ent == nil { // the program's default, or an entry that does not compile
		s.readProgram() // defaults still have operands and may name protected paths
		return m.Class
	}
	if s.p = mp; s.ent != matched { // the words as the entry reads them, unless MatchEntry split them already
		cl := cmdline{slash: e.Program == "cmd" || e.Program == "cmd.exe", base: s.row.base, frozen: s.row.FrozenOptions}
		n, _ := cl.globals(e.Args)
		k, used, _ := cl.matchEntrySub(s.ent, e.Args[n:]) // the words MatchEntry matched
		s.p = cl.parse(s.ent, e.Args[n:], k, used)
	}
	// The detectors of §6.7, as NetworkCommand applies them, on the entry's
	// class. They only raise; the two reads the vectors require are lowered
	// here: an az devops invoke that only reads, and a gh api call without a
	// write marker that is an Actions read (NOS-01, GHA-33; a GET with a
	// field is not). The gh api read needs every method to say GET and no
	// word to be an expansion: -X "$M" or …/runs/1/$OP may be a write.
	det := NetMatch{EntryMatch: EntryMatch{Class: s.ent.Class}}
	methods := t.methods(e.Args)
	marked := t.markedWith(s.distinctArgs(), methods)
	applyDetector(s.ent.Detector, &det, &s.p, e.Args, marked, methods)
	api := s.ent.Detector == "gh_api"
	switch {
	case det.Destination != "": // a detector raised the class
	case s.ent.Detector == "az_devops_invoke" && azReads(e.Args), api && !marked && ghReads(methods, e.Args, s.p.args):
		det.Class = ClassRead
	}
	class, writes := det.Class, slices.Clone(m.Writes)
	for _, wo := range s.ent.WriteOptions {
		if wo.Target != "value" && wo.applies(word0(s.p.sub)) && slices.ContainsFunc(s.p.opts, func(o option) bool { return o.is(wo.Opt) }) {
			writes = append(writes, ".") // curl -O, yq -i: a file in the working directory
		}
	}
	if s.ent.Detector == "az_devops_invoke" { // every occurrence is a file that may be written
		writes = append(writes, azOption(e.Args, "--out-file")...)
	}
	for _, name := range s.ent.TargetOption { // cp -t dir
		writes = append(writes, everyOptionValue(s.p.rest, name)...)
	}
	for _, w := range writes {
		s.add(w, OpWrite, SourceOption)
	}
	rules := map[string]any{cmp.Or(s.ent.PathOp, OpRead): s.ent.Paths} // a rule without path_op reads
	if both, ok := s.ent.Paths.(map[string]any); ok {
		rules = both
	}
	for _, op := range [...]string{OpRead, OpWrite} {
		rule, ok := rules[op].(string)
		if !ok {
			continue
		}
		words, known := rulePaths(rule, &s.p)
		if !known { // fail closed: the entry names paths this version cannot find
			s.res.Paths = append(s.res.Paths, PathRef{Op: op, Source: SourceArg})
		}
		for _, w := range words {
			s.add(w, op, SourceArg)
		}
	}
	// §4.1, every other operand: a word that looks like a path is one. The
	// words of gh api are an API path, a jq filter and fields, not files.
	if s.ent.Paths == nil && !api {
		for _, w := range e.Args {
			if isOptionWord(w) {
				_, w, _ = strings.Cut(w, "=")
			}
			if looksLikePath(w) && w != m.Cwd && !slices.Contains(writes, w) {
				s.add(w, OpRead, SourceArg)
			}
		}
	}
	return class
}

// readProgram records the paths of a read program (§4.1): the values of its
// write options, and every other word or option value (--name=value,
// -xvalue) that looks like a path, holds an expansion (echo and printf
// excepted: their words are text) or, for at most MaxExistChecks bare words
// per command, names an existing file. A bare word past the checks is
// unresolved.
func (s *segState) readProgram() {
	args, c := s.e.Args, s.c
	text := s.e.Program == "echo" || s.e.Program == "printf"
	wopts, op := c.t.ReadPrograms.WriteOptions[s.e.Program], OpRead
	for _, wo := range wopts { // yq -i: every operand is written
		if wo.Target != "value" && (wo.Opt == "*" || slices.Contains(args, wo.Opt)) {
			op = OpWrite
		}
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		if isOptionWord(w) {
			written := false
			for _, wo := range wopts {
				if v, n, ok := optionValue(args[i:], wo.Opt); ok && wo.Target == "value" {
					s.add(v, OpWrite, SourceOption)
					i, written = i+n-1, true
					break
				}
			}
			name, v, long := strings.Cut(w, "=")
			if !long && !strings.HasPrefix(name, "--") {
				v = w[2:] // -fvalue
			}
			if !written && (looksLikePath(v) || !text && strings.Contains(v, "$")) {
				s.add(v, OpRead, SourceOption)
			}
			continue
		}
		switch {
		case strings.Contains(w, "://"):
		case op == OpWrite || looksLikePath(w) || !text && strings.Contains(w, "$"):
			s.add(w, op, SourceArg)
		case c.sc.Normalise != nil && c.checks >= MaxExistChecks: // fail closed past the checks
			s.res.Paths = append(s.res.Paths, PathRef{Op: OpRead, Source: SourceArg})
		case c.sc.Normalise != nil:
			c.checks++
			if p, exists, ok := c.sc.Normalise(w, s.dir); ok && exists {
				s.res.Paths = append(s.res.Paths, PathRef{Path: p, Op: OpRead, Source: SourceArg, Exists: true})
			}
		}
	}
}

// raise applies the raise rules of §6.6 rule 2 to the class base and sets the
// class and the tags of the segment.
func (s *segState) raise(base Class) {
	t, sc, e := s.c.t, s.c.sc, s.e
	class := maxClass(base, t.wrapperFloor(e.Wrappers))
	// The tests below hold when one word has a property; repeats add nothing.
	args := s.distinctArgs()
	words := append(make([]string, 0, len(args)+len(e.Source.Redirs)+len(e.Source.Assigns)), args...)
	for _, r := range e.Source.Redirs {
		words = append(words, r.Target)
	}
	for _, a := range e.Source.Assigns {
		words = append(words, a.Value)
	}
	// §6.2: a substitution as an argument. For the excepted segments, the
	// same as ClassifyCommand's, the inner command decides once it is
	// classified (substituted).
	text := substExcepted(e, s.res.Rule == "assignment", s.res.Rule == "read_program")
	subst := slices.ContainsFunc(words, substitutes)
	if s.c.excepted = text && subst; subst && !text {
		class, s.tags = maxClass(class, ClassUnknown), append(s.tags, TagIndirection)
	}
	if s.ent != nil && s.ent.Hosts != nil { // 2.1 API destination, 2.2 http client
		switch marked := t.writeMarker(args); {
		case t.outbound(e.Program, args, marked):
			class = ClassOutbound
		case marked && s.row.base.Detector == "http_client":
			class = maxClass(class, ClassPublish)
		}
	}
	wasRead := class == ClassRead
	sensitive, credential := t.sensitive(words)
	// Even an argument-less read may inspect the working directory. An
	// absent, excluded or out-of-root directory cannot establish read-ok.
	outside, written := !sc.inRoots(s.dir), false
	for _, r := range s.res.Paths {
		in := sc.inRoots(r.Path)
		switch {
		case r.Op == OpRead:
			outside = outside || !in
			credential = credential || sc.InScope != nil && r.Path != "" && sc.InScope(r.Path, ScopeSecrets)
		case !in || sc.readOnly(r.Path): // 2.4: a write outside the roots or into a read-only root
			class = maxClass(class, ClassUnknown)
		default:
			written = written || !sc.writable(r.Path)
		}
		if r.Op == OpWrite && sc.selfModify(r.Path) { // 2.6
			s.tags = append(s.tags, TagSelfModify)
		}
	}
	switch {
	case wasRead && (outside || sensitive): // 2.3 scope rule
		class = maxClass(class, ClassUnknown)
	case wasRead && written: // 2.4 write rule
		class = maxClass(class, ClassLocal)
	}
	if s.ent != nil && s.ent.DeployWordCheck && slices.ContainsFunc(s.p.rest, func(w string) bool { // 2.5
		return slices.Contains(t.DeployWords, strings.ToLower(w))
	}) {
		class = maxClass(class, ClassUnknown)
	}
	if s.ent != nil && s.ent.CredentialIf != "" && slices.Contains(e.Args, s.ent.CredentialIf) {
		credential = true
	}
	if credential { // 2.7
		s.tags = append(s.tags, TagCredentialAccess)
	}
	s.res.Class = class
}

// wrapperFloor is the highest inner_class_floor of the table rows of the
// removed wrappers (xargs, watch, sudo, doas); read when none has one.
func (t *Table) wrapperFloor(wrappers []string) Class {
	class := ClassRead
	for _, row := range t.Wrappers {
		name, _ := row["program"].(string)
		if floor, ok := row["inner_class_floor"].(string); ok && slices.Contains(wrappers, name) {
			class = maxClass(class, Class(floor))
		}
	}
	return class
}

// substExcepted is the exception of §6.2 that Classify and ClassifyCommand
// share: a substitution in the words of an assignment, or of echo, printf,
// test or [ from the read programs without a wrapper, does not by itself
// make the segment unknown + indirection; the inner command must still be
// read without network, which each caller checks. assignment and reader say
// which rule decided the segment.
func substExcepted(e *Effective, assignment, reader bool) bool {
	return assignment || reader && len(e.Wrappers) == 0 && slices.Contains([]string{"echo", "printf", "test", "["}, e.Program)
}

// substitutes reports whether a word holds a command or process substitution.
// Parse keeps the source text of an expansion, so a quoted "$(" counts too.
func substitutes(w string) bool {
	return strings.ContainsAny(w, "`") || strings.Contains(w, "<(") || strings.Contains(w, ">(") ||
		strings.Contains(strings.ReplaceAll(w, "$((", ""), "$(")
}

// sensitive reports whether a word holds a sensitive word of the table or
// expands a variable whose name holds a credential variable word (§6.6 rule
// 2.3), and whether that names a credential (rule 2.7): a variable, or a
// sensitive word that is a file name (one with ".", "_" or "/").
func (t *Table) sensitive(words []string) (hit, credential bool) {
	shortest := math.MaxInt // an ASCII word shorter than every sensitive word holds none
	for _, sw := range t.SensitiveWords {
		shortest = min(shortest, len(sw))
	}
	for _, w := range words {
		if len(w) >= shortest || !isASCII(w) {
			low := strings.ToLower(w)
			for _, sw := range t.SensitiveWords {
				if strings.Contains(low, sw) {
					hit, credential = true, credential || strings.ContainsAny(sw, "._/")
				}
			}
		}
		if strings.IndexByte(w, '$') < 0 {
			continue
		}
		for _, part := range strings.Split(w, "$")[1:] {
			name := strings.ToUpper(strings.TrimPrefix(part, "{"))
			if end := strings.IndexFunc(name, func(r rune) bool { return r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') }); end >= 0 {
				name = name[:end]
			}
			if slices.ContainsFunc(t.CredentialVariableWords, func(cw string) bool { return strings.Contains(name, cw) }) {
				hit, credential = true, true
			}
		}
	}
	return hit, credential
}

// writeMarker reports whether the words carry a write marker of the table
// (write_markers): a method word, a data option, a method option with a
// method word attached (-XPOST, --request=POST) or an argument prefix.
func (t *Table) writeMarker(args []string) bool {
	return t.attachedWriteMarker(args)
}

// distinct returns the words without repeats, in the order of their first
// occurrence; words itself when it is short.
func distinct(words []string) []string {
	if len(words) <= 16 {
		return words
	}
	seen := make(map[string]bool)
	var out []string
	for i, w := range words {
		if i > 0 && w == words[i-1] || i > 1 && w == words[i-2] { // a repeat, without the map
			continue
		}
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// isASCII reports whether s has only ASCII characters.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// outbound reports whether a URL among the words, or a word, matches a row of
// api_destinations (§7.3). marked says that the segment has a write marker. A
// malformed host glob or a path expression that does not compile matches.
func (t *Table) outbound(program string, args []string, marked bool) bool {
	type hostPath struct{ host, path string }
	var urls []hostPath // of the words with "://", which the host rows read
	for _, a := range args {
		_, rest, ok := strings.Cut(a, "://")
		if !ok {
			continue
		}
		host, urlPath := rest, ""
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			host, urlPath = rest[:i], rest[i:]
		}
		if i := strings.IndexAny(urlPath, "?#"); i >= 0 {
			urlPath = urlPath[:i]
		}
		host, _, _ = strings.Cut(strings.ToLower(host[strings.LastIndexByte(host, '@')+1:]), ":")
		urls = append(urls, hostPath{host, urlPath})
	}
	for _, d := range t.APIDestinations {
		if needs, _ := d["needs_write"].(bool); needs && !marked {
			continue
		}
		if word, _ := d["word"].(string); word != "" {
			only, limited := d["programs_only"].([]any)
			if (!limited || slices.Contains(only, any(program))) && slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, word) }) {
				return true
			}
			continue
		}
		glob, _ := d["host"].(string)
		expr, _ := d["path"].(string)
		const meta = `*?[]\`
		prefix, suffix := glob, glob[strings.LastIndexAny(glob, meta)+1:] // the literal ends, cheaper than path.Match
		if i := strings.IndexAny(glob, meta); i >= 0 {
			prefix = glob[:i]
		}
		if len(urls) > 0 && strings.ContainsAny(glob, `[\`) { // only these can make a glob malformed
			if _, err := path.Match(glob, ""); err != nil {
				return true // an invalid destination rule cannot rule out outbound
			}
		}
		var re *regexp.Regexp // compiled when the first host matches
		for _, u := range urls {
			if !strings.HasPrefix(u.host, prefix) || !strings.HasSuffix(u.host, suffix) {
				continue
			}
			if ok, _ := path.Match(glob, u.host); !ok {
				continue
			}
			if re == nil {
				var err error
				if re, err = regexp.Compile(expr); err != nil {
					return true // an invalid path expression cannot rule out outbound
				}
			}
			if re.MatchString(u.path) {
				return true
			}
		}
	}
	return false
}
