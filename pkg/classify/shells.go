// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	json "encoding/json/v2"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Result is the classification of one command line: the most severe segment
// decides the class and the tags are the union (guard-classification §6.6
// rule 1).
type Result struct {
	Class Class
	// Tags are sorted and unique; nil when there is none.
	Tags []string
	// Segments are the classified segments in source order, the segments of a
	// substitution or of a shell body after the segment that contains them.
	Segments []ClassifiedSegment
	// Hosts are the lower-cased hosts of the URL literals in inline code whose
	// detector matched a network pattern (§6.5) and, after a parse error, of
	// the URL literals in the raw text of the command or of the shell body that
	// does not parse (§6.9); sorted and unique.
	Hosts []string
	// ParseError is set when the parser rejected the command (§6.9). It
	// carries the position, never the input. There are then no Segments, unless
	// the command was truncated (see classifier.rejected).
	ParseError string
	// Truncated says that the command was longer than MaxInputBytes and only
	// its first MaxInputBytes bytes were classified (§6.1 (1)).
	Truncated bool
	// Limits names the limits the command exceeded (LimitInputBytes,
	// LimitDepth, LimitSegments, LimitWords, LimitNesting, LimitWrappers);
	// sorted and unique.
	Limits []string
}

// ClassifiedSegment is one segment (§6.2) with its class.
type ClassifiedSegment struct {
	Program    string // effective program after unwrapping, as a base name
	Subcommand string // the sub-command words the table entry matched
	Class      Class
	Tags       []string // sorted and unique; nil when there is none
	// Rule is the id of the table entry that decided, or the name of the
	// §6.2 to §6.4 form that did.
	Rule     string
	Wrappers []string // removed wrappers, outermost first
	Depth    int      // 0 at the top level, +1 in a substitution, subshell or body
}

// ClassifyCommand classifies a POSIX command line with the structure rules
// of guard-classification: segments and the substitution exception
// (§6.2), wrappers and functions (§6.3), shells, eval, interpreters and
// decode pipelines (§6.4), the inline detectors (§6.5) and the limits of §6.1
// and §6.9. A segment's class is the class of its table entry (MatchEntry) or
// of the read_programs list. It never executes anything. Parse failure gives
// unknown + indirection. Unmatched input beyond a limit is at least unknown;
// limits other than the word limit also add indirection (§6.9).
//
// Not applied yet: the raise rules of §6.6 rule 2 (destinations, write
// markers, scope, redirection writes, deploy words, self_modify), the host
// rules of §7, policy entries (§6.8) and the dialects of §6.10. The class of
// a command that those rules would raise is therefore too low here.
func (t *Table) ClassifyCommand(command string) Result {
	text, truncated := truncate(command)
	c := newClassifier(t, truncated)
	v, err := c.command(text, 0)
	res := Result{Truncated: truncated}
	if err != nil {
		res.ParseError = err.Error()
		c.hosts = append(c.hosts, urlHosts(text)...)
	}
	if truncated {
		c.limits = append(c.limits, LimitInputBytes)
	}
	if truncated || c.w.err != nil {
		v.merge(failClosed())
	}
	res.Class, res.Tags = v.orRead(), sortedSet(v.tags)
	res.Segments, res.Hosts, res.Limits = c.segs, sortedSet(c.hosts), sortedSet(c.limits)
	return res
}

// verdict is a class with its tags; the zero class ranks below read.
type verdict struct {
	class Class
	tags  []string
}

func rank(c Class) int {
	return slices.Index([]Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound}, c)
}

// raise lifts the class to at least class and adds the tags it does not have:
// a long pipeline merges its verdict once per stage, and repeated tags would
// make that quadratic.
func (v *verdict) raise(class Class, tags ...string) {
	if rank(class) > rank(v.class) {
		v.class = class
	}
	for _, tag := range tags {
		if !slices.Contains(v.tags, tag) {
			v.tags = append(v.tags, tag)
		}
	}
}

func (v *verdict) merge(o verdict) { v.raise(o.class, o.tags...) }

func (v *verdict) orRead() Class {
	if v.class == "" {
		return ClassRead
	}
	return v.class
}

// classifier walks one command line; its counters run over all nesting levels.
type classifier struct {
	t         *Table
	w         walker // renders words like Parse
	segs      []ClassifiedSegment
	hosts     []string
	limits    []string
	funcs     map[string]verdict // functions defined so far (§6.2)
	redirs    []*syntax.Redirect // redirections inherited from compound commands
	words     int
	inPipe    bool
	decoded   bool // a decoder ran in an earlier stage of the current pipeline
	truncated bool // the command was cut: a syntax error can come from the cut
}

func newClassifier(t *Table, truncated bool) *classifier {
	return &classifier{
		t: t, w: walker{printer: syntax.NewPrinter()}, funcs: map[string]verdict{}, truncated: truncated,
	}
}

// command parses text, whose segments are at depth, and classifies it. A
// text that does not parse (err is the syntax error), is nested too deep or
// is empty is not read: it is at least unknown. Like Parse it uses the Bash
// dialect only (§6.1): Bash runs the lines before a syntax error, and the tree
// of another dialect can hide a command in them.
func (c *classifier) command(text string, depth int) (verdict, error) {
	if depth > MaxDepth {
		return c.limit(LimitDepth), nil
	}
	if bracketsTooDeep(text) {
		return c.limit(LimitNesting), nil
	}
	if !c.truncated && pipeAtEnd(text) { // never parses: skip the parse
		return failClosed(), operatorAtEnd(text)
	}
	f, err := parseShell(text, syntax.LangBash)
	if err != nil {
		return c.rejected(text, depth), err
	}
	if treeTooDeep(f) {
		return c.limit(LimitNesting), nil
	}
	if len(f.Stmts) == 0 {
		return verdict{class: ClassUnknown}, nil
	}
	return c.shellList(f.Stmts, depth), nil
}

// shellList is list for the statements of a whole text. A body runs in
// another shell (eval is treated the same): it does not see the functions
// around it and its own do not outlive it.
func (c *classifier) shellList(stmts []*syntax.Stmt, depth int) verdict {
	outer := c.funcs
	c.funcs = map[string]verdict{}
	v := c.list(stmts, depth)
	c.funcs = outer
	return v
}

// list classifies statements that run one after the other in the current
// shell and records the functions they define. §6.3 step 5: only a
// definition that is a statement of its own (not conditional, not in a
// subshell, not in the background) certainly holds for the calls after it. A
// block or a timed statement runs in the current shell too, unless it has a
// redirection, which can fail and skip it.
func (c *classifier) list(stmts []*syntax.Stmt, depth int) verdict {
	var v verdict
	for _, st := range stmts {
		here := !st.Background && !st.Coprocess
		switch cmd := st.Cmd.(type) {
		case *syntax.Block:
			if here && len(st.Redirs) == 0 {
				v.merge(c.list(cmd.Stmts, depth))
				continue
			}
		case *syntax.TimeClause:
			if here && len(st.Redirs) == 0 && cmd.Stmt != nil {
				v.merge(c.list([]*syntax.Stmt{cmd.Stmt}, depth))
				continue
			}
		}
		body := c.visit(st, depth)
		if fn, ok := st.Cmd.(*syntax.FuncDecl); ok && fn.Name != nil && here {
			c.funcs[fn.Name.Value] = verdict{body.orRead(), body.tags}
		}
		v.merge(body)
	}
	return v
}

// visit classifies every segment below node, in source order (§6.2).
func (c *classifier) visit(node syntax.Node, depth int) verdict {
	var v verdict
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			if isCompound(n.Cmd) && len(n.Redirs) > 0 {
				v.merge(c.compound(n, depth))
				return false
			}
			switch cmd := n.Cmd.(type) {
			case nil, *syntax.CallExpr, *syntax.DeclClause:
				v.merge(c.segment(n, depth))
				return false
			case *syntax.FuncDecl:
				// The body is classified as if it ran (§6.2); command records the
				// name. The parser accepts a function without a name: () body.
				if cmd.Body != nil {
					v.merge(c.visit(cmd.Body, depth))
				}
				return false
			case *syntax.BinaryCmd:
				if _, pipe := isPipe(cmd); pipe {
					v.merge(c.pipeline(cmd, depth))
					return false
				}
			}
		case *syntax.CmdSubst:
			v.merge(c.loose(n.Stmts, depth))
			return false
		case *syntax.ProcSubst:
			v.merge(c.loose(n.Stmts, depth))
			return false
		case *syntax.Subshell:
			v.merge(c.nested(n.Stmts, depth+1))
			return false
		}
		return true
	})
	return v
}

// compound carries the enclosing redirects into each command, restoring them
// afterwards. Redirect bodies remain data until a shell or interpreter reads them.
func (c *classifier) compound(s *syntax.Stmt, depth int) verdict {
	saved := c.redirs
	c.redirs = append(slices.Clip(saved), s.Redirs...)
	inner := *s
	inner.Redirs = nil
	v := c.visit(&inner, depth)
	c.redirs = saved
	for _, r := range s.Redirs {
		if r.Hdoc == nil && r.Op != syntax.WordHdoc {
			v.merge(c.visit(r, depth))
		}
	}
	return v
}

// pipeline visits the stages in order; decoded is reset where the outermost
// pipeline ends.
func (c *classifier) pipeline(bc *syntax.BinaryCmd, depth int) verdict {
	outer := !c.inPipe
	c.inPipe = true
	v := c.visit(bc.X, depth)
	v.merge(c.visit(bc.Y, depth))
	if outer {
		c.inPipe, c.decoded = false, false
	}
	return v
}

// nested classifies the statements of a substitution or subshell at depth.
func (c *classifier) nested(stmts []*syntax.Stmt, depth int) verdict {
	if depth > MaxDepth {
		return c.limit(LimitDepth)
	}
	var v verdict
	for _, s := range stmts {
		v.merge(c.visit(s, depth))
	}
	return v
}

// loose classifies a substitution that no segment contains (a for list, a
// case word, [[ … ]], arithmetic): no read program is around it, so it is
// unknown + indirection (§6.2, legacy step 4).
func (c *classifier) loose(stmts []*syntax.Stmt, depth int) verdict {
	v := failClosed()
	if len(c.segs) < MaxSegments {
		c.segs = append(c.segs, ClassifiedSegment{
			Program: ProgramNone, Class: v.class, Tags: sortedSet(v.tags), Rule: "substitution", Depth: depth,
		})
	}
	v.merge(c.nested(stmts, depth+1))
	return v
}

// segment classifies the simple command or declaration of s and the
// substitutions in its words. The result includes the substitutions.
func (c *classifier) segment(s *syntax.Stmt, depth int) verdict {
	if len(c.segs) >= MaxSegments {
		return c.limit(LimitSegments)
	}
	c.w.segs = c.w.segs[:0]
	c.w.stmt(s, depth)
	if len(c.w.segs) != 1 { // the walker renders one segment; anything else is not matched
		v, _ := c.substitutions(s, depth)
		v.merge(failClosed())
		return v
	}
	seg := c.w.segs[0]
	if c.words += 1 + len(seg.Args); c.words > MaxWords {
		c.limits = append(c.limits, LimitWords)
		return verdict{class: ClassUnknown} // §6.9: the rest is not matched
	}
	idx := len(c.segs)
	c.segs = append(c.segs, ClassifiedSegment{})
	inner, subs := c.substitutions(s, depth)

	e, v, rule, sub := c.effective(seg, s, depth)
	// §6.2: a substitution makes its segment unknown + indirection, unless the
	// inner command is read without network and feeds echo, printf, test, [
	// or an assignment.
	reader := substExcepted(&e, rule == "assignment", rule == "read_programs")
	if subs > 0 && (!reader || rank(inner.class) > rank(ClassRead) || slices.Contains(inner.tags, TagNetwork)) {
		v.merge(failClosed())
	}
	if c.inPipe && isDecoder(e) {
		c.decoded = true
	}
	c.segs[idx] = ClassifiedSegment{
		Program: e.Program, Subcommand: sub, Class: v.orRead(), Tags: sortedSet(v.tags),
		Rule: rule, Wrappers: e.Wrappers, Depth: depth,
	}
	v.merge(inner)
	return v
}

// substitutions classifies the command and process substitutions in s one
// level deeper and counts them.
func (c *classifier) substitutions(s *syntax.Stmt, depth int) (inner verdict, subs int) {
	syntax.Walk(s, func(n syntax.Node) bool {
		var stmts []*syntax.Stmt
		switch n := n.(type) {
		case *syntax.CmdSubst:
			stmts = n.Stmts
		case *syntax.ProcSubst:
			stmts = n.Stmts
		default:
			return true
		}
		subs++
		inner.merge(c.nested(stmts, depth+1))
		return false
	})
	return inner, subs
}

// effective unwraps seg (§6.3) and applies the forms of §6.4 to the
// effective program. rule names the table entry or the form that decided.
func (c *classifier) effective(seg Segment, s *syntax.Stmt, depth int) (e Effective, v verdict, rule, sub string) {
	e, words, local, tooMany := unwrapShallow(seg)
	if c.words += e.split; c.words > MaxWords {
		c.limits = append(c.limits, LimitWords)
		return e, verdict{class: ClassUnknown}, LimitWords, ""
	}
	spec, interp := interpreterFor(e.Program)
	switch {
	case tooMany:
		v, rule = c.limit(LimitWrappers), LimitWrappers
	case e.Form == FormQuery:
		v.class = ClassRead
	case e.Form == FormAlone:
		v.class = ClassUnknown
	case e.Form == FormShellCommand: // watch hands its words to sh -c
		v = c.body(strings.Join(words, " "), c.literal(s, words, 0, len(words)), depth)
	case isShell(e.Program):
		v = c.shell(&e, s, depth)
	case e.Program == "eval":
		e.Form = FormEval
		v = failClosed()
		if len(e.Args) > 0 {
			v = c.body(strings.Join(e.Args, " "), c.literal(s, e.Args, 0, len(e.Args)), depth)
		}
	case e.Program == "source" || e.Program == ".":
		e.Form, v = FormSource, failClosed()
	case interp:
		v = c.interpreter(&e, s, spec)
		if e.Form == FormFile || e.Form == FormStdin {
			// Table entries can raise an opaque script's verdict, but cannot
			// remove the interpreter's unknown floor or indirection tag.
			m := c.t.MatchEntry(e.Program, e.Args)
			v.raise(m.Class, m.Tags...)
		}
	}
	if e.Form == FormPlain && !tooMany {
		v, rule, sub = c.plain(e)
		if decl, ok := declarationAssignment(s); ok && (rule == "" || v.class == ClassRead) {
			v, rule = verdict{class: ClassRead}, "assignment"
			for _, as := range decl.Args {
				e.sensitiveAssign(as.Name.Value)
			}
			if slices.Contains(e.Tags, TagIndirection) {
				v.merge(failClosed())
			}
		}
		if body := findBody(e.Args); e.Program == "find" && body != "" {
			v.merge(c.body(body, true, depth))
		}
	} else if rule == "" {
		rule = string(e.Form)
	}
	if floor := c.t.wrapperFloor(e.Wrappers); floor != ClassRead {
		v.raise(floor) // table wrappers: inner_class_floor
	}
	if local {
		v.merge(failClosed()) // a repository file, not the program of its base name
	}
	if c.decoded && (isShell(e.Program) || interp) {
		v.raise(ClassUnknown, TagIndirection, TagInstall) // §6.4: a decode pipeline
	}
	v.tags = append(v.tags, e.Tags...)
	return e, v, rule, sub
}

// declarationAssignment accepts only scalar assignments without declaration
// options. Arithmetic, array and nameref declarations are not read exceptions.
func declarationAssignment(s *syntax.Stmt) (*syntax.DeclClause, bool) {
	d, ok := s.Cmd.(*syntax.DeclClause)
	if !ok || len(d.Args) == 0 {
		return nil, false
	}
	for _, as := range d.Args {
		if as.Naked || as.Name == nil || as.Index != nil || as.Array != nil || as.Value == nil {
			return nil, false
		}
	}
	return d, true
}

// plain is the verdict of an ordinary program: its table entry or the
// read_programs list; a program that neither knows is unknown without tags
// (§6.6 rule 3). A call of a function defined earlier in the input is the
// body (§6.3 step 5); when the name is also a known program the call keeps
// at least that program's verdict, so that a definition cannot lower it.
func (c *classifier) plain(e Effective) (v verdict, rule, sub string) {
	if e.Program == ProgramNone {
		return verdict{class: ClassRead}, "assignment", ""
	}
	if e.Program == "unset" {
		clear(c.funcs) // unset -f removes a function; which one is not tracked
	}
	m := c.t.MatchEntry(e.Program, e.Args)
	v, rule, sub = verdict{m.Class, m.Tags}, m.Rule, m.Subcommand
	if rule == "" {
		v, rule = c.auxiliary(e)
	}
	if rule == "" && slices.Contains(c.t.ReadPrograms.Programs, e.Program) {
		v, rule = verdict{class: ClassRead}, "read_programs"
	}
	if fn, ok := c.funcs[e.Program]; ok && len(e.Wrappers) == 0 {
		if rule == "" {
			v = verdict{}
		}
		v.merge(fn)
		return v, "function", ""
	}
	return v, rule, sub
}

// auxiliary reads the DNS and indirection rows that live outside programs.
// Decoder conditions use the ordinary entry matcher, including option boundaries.
func (c *classifier) auxiliary(e Effective) (verdict, string) {
	if class, ok := c.t.dnsClass(e.Program); ok {
		return verdict{class: class, tags: []string{TagNetwork}}, "dns_programs"
	}
	for _, row := range c.t.IndirectionPrograms {
		if row["program"] != e.Program {
			continue
		}
		data, err := json.Marshal(row)
		var r indirectionShape
		if err != nil || json.Unmarshal(data, &r) != nil {
			return failClosed(), "invalid:indirection_programs"
		}
		if r.When == nil {
			r.When = &c.t.noWhen
		}
		entry := &entryRow{Class: r.Class, When: r.When}
		if entry.compile() != nil {
			return failClosed(), "invalid:indirection_programs"
		}
		line := cmdline{base: &progRow{Program: e.Program}}
		args := line.parse(entry, e.Args, 0, nil)
		if line.holds(entry, &args) {
			return verdict{class: r.Class, tags: r.Tags}, "indirection_programs"
		}
	}
	return verdict{class: ClassUnknown}, ""
}

// shell applies the shell rows of §6.4 and sets e.Form.
func (c *classifier) shell(e *Effective, s *syntax.Stmt, depth int) verdict {
	form, body := shellForm(e.Args)
	e.Form = form
	v := failClosed()
	if form == FormVersion {
		return verdict{class: ClassRead}
	}
	if form == FormShellCommand {
		return c.body(e.Args[body], c.literal(s, e.Args, body, body+1), depth)
	}
	if form == FormShellStdin {
		v.tags = append(v.tags, TagInstall)
		if text, literal, ok := c.stdinText(s); ok { // a here-document is the body
			v.merge(c.body(text, literal, depth))
		}
	}
	return v
}

// shellForm reads the words after a shell like unwrapper.shell: body is the
// index of the -c body. A shell with --version alone is a query, and a shell
// whose first operand is a process substitution reads it (sh <(…)).
func shellForm(args []string) (form Form, body int) {
	if len(args) == 1 && args[0] == "--version" {
		return FormVersion, 0
	}
	cmd, stdin := false, false
	i := 0
options:
	for ; i < len(args); i++ {
		w := args[i]
		if w == "--" || w == "-" {
			i++
			break
		}
		switch {
		case w == "--rcfile" || w == "--init-file" || w == "--emulate":
			i++
		case strings.HasPrefix(w, "--"):
		case len(w) > 1 && (w[0] == '-' || w[0] == '+'):
			cmd = cmd || (w[0] == '-' && strings.ContainsRune(w[1:], 'c'))
			stdin = stdin || strings.ContainsRune(w[1:], 's')
			// -o/+o option-name, -O/+O shopt-name: each takes the next word.
			i += strings.Count(w[1:], "o") + strings.Count(w[1:], "O")
		default:
			break options
		}
	}
	switch {
	case cmd && i < len(args):
		return FormShellCommand, i
	case stdin || i >= len(args) || strings.HasPrefix(args[i], "<(") || isStdinPath(args[i]):
		return FormShellStdin, 0
	}
	return FormShellFile, 0
}

// isStdinPath reports a path that names standard input or another open
// descriptor (/dev/stdin, /dev/fd/N, /proc/<pid>/fd/N): a shell or an
// interpreter on it reads a stream, not a file (§6.4).
func isStdinPath(w string) bool {
	if w == "/dev/stdin" || strings.HasPrefix(w, "/dev/fd/") {
		return true
	}
	rest, ok := strings.CutPrefix(w, "/proc/")
	_, fd, _ := strings.Cut(rest, "/")
	return ok && strings.HasPrefix(fd, "fd/")
}

// interpreter applies the interpreter rows of §6.4 and sets e.Form; the
// tags of inline code and of modules are added to e.Tags by inline.go.
func (c *classifier) interpreter(e *Effective, s *syntax.Stmt, spec interpSpec) verdict {
	err := e.interpreter(spec)
	if text, _, ok := c.stdinText(s); ok && err == nil && e.Form == FormStdin {
		err = e.inlineCode(spec, "<<", text, nil) // a here-document is the code
	}
	if err != nil {
		e.Form = FormInline
		return failClosed()
	}
	if e.Inline != nil {
		c.hosts = append(c.hosts, e.Inline.Hosts...)
	}
	local := e.Form == FormModule && slices.Contains([]string{"pytest", "unittest", "mypy", "ruff"}, e.Module)
	if e.Form == FormVersion {
		return verdict{class: ClassRead}
	}
	if local {
		return verdict{class: ClassLocal}
	}
	return verdict{class: ClassUnknown} // python -m pip is FormPlain: the caller asks the table
}

// body classifies the text that a shell runs (sh -c, eval, watch, a
// here-document) one level deeper: max(body, unknown) + indirection. A text
// that is not literal is not classified (§6.4). A syntax error in a body is
// unknown + indirection and leaves the URL hosts of its raw text (§6.9).
func (c *classifier) body(text string, literal bool, depth int) verdict {
	v := failClosed()
	if literal {
		inner, err := c.command(text, depth+1)
		if err != nil {
			c.hosts = append(c.hosts, urlHosts(text)...)
		}
		v.merge(inner)
	}
	return v
}

// literal reports whether the words tail[from:to] are written without an
// expansion or substitution; tail are the last words of the simple command
// of s. If env -S split a word, all source words must be literal: splitEnv
// already rejects expansion and escape syntax in the split value.
func (c *classifier) literal(s *syntax.Stmt, tail []string, from, to int) bool {
	call, _ := s.Cmd.(*syntax.CallExpr)
	if call == nil {
		return false
	}
	if len(tail) <= len(call.Args) {
		off, matched := len(call.Args)-len(tail), true
		for i := from; i < to; i++ {
			wd := call.Args[off+i]
			matched = matched && isLiteral(wd) && c.w.word(wd) == tail[i]
		}
		if matched {
			return true
		}
	}
	return !slices.ContainsFunc(call.Args, func(w *syntax.Word) bool { return !isLiteral(w) })
}

func isLiteral(wd *syntax.Word) bool {
	for _, part := range wd.Parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if _, ok := q.(*syntax.Lit); !ok {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// stdinText returns the last here-document or here-string directed to stdin,
// unless a later redirect replaces stdin. A literal here-document is returned
// as written: the shell that reads it removes the quoting.
func (c *classifier) stdinText(s *syntax.Stmt) (text string, literal, ok bool) {
	for _, r := range slices.Concat(c.redirs, s.Redirs) {
		if r.N != nil {
			if strings.TrimLeft(r.N.Value, "0") != "" {
				continue
			}
		} else if !strings.HasPrefix(r.Op.String(), "<") {
			continue // output redirections default to fd 1
		}
		text, literal, ok = c.w.stdin(r)
	}
	return text, literal, ok
}

// unwrapShallow applies §6.3 to seg like unwrapper.segment, without parsing
// a body: for a wrapper that hands its words to sh -c (watch), body holds
// those words and e.Form is FormShellCommand. local reports that a program
// word was a path to a file of the repository (isLocalPath); unlike
// unwrapper.segment it goes on with the base name, whose verdict can only
// raise the result. tooMany reports more than MaxWrappers wrapper levels.
func unwrapShallow(seg Segment) (e Effective, body []string, local, tooMany bool) {
	e = Effective{Program: seg.Program, Depth: seg.Depth, Source: seg}
	for _, as := range seg.Assigns {
		e.sensitiveAssign(as.Name)
	}
	if seg.Program == ProgramNone {
		return e, nil, local, false
	}
	words := append([]string{seg.Program}, seg.Args...)
	for {
		prog := programName(words[0])
		e.Program, e.Args = prog, words[1:]
		local = local || isLocalPath(words[0])
		if prog == ProgramDynamic {
			e.Tags = append(e.Tags, TagIndirection)
			return e, nil, local, false
		}
		spec, ok := wrapperSpecFor(prog)
		if !ok {
			return e, nil, local, false
		}
		rest, viaShell, done := e.wrapper(prog, spec)
		switch {
		case done:
			return e, nil, local, false
		case len(e.Wrappers) > MaxWrappers:
			return e, nil, local, true
		case viaShell:
			e.Wrappers = e.Wrappers[:len(e.Wrappers)-1]
			e.Form = FormShellCommand
			return e, rest, local, false
		}
		words = rest
	}
}
