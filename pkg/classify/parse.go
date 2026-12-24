// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Parse splits a shell command line into its segments (guard-classification
// §6.1 to §6.3, without wrapper unwrapping). It parses with the Bash dialect
// and falls back to POSIX; it never executes anything. On any error the
// result has no segments: a *LimitError when a §6.9 limit is exceeded, a
// *SyntaxError when the input does not parse, or a *ParserError if parsing
// or tree processing panics.
func Parse(command string) (Parsed, error) {
	p, _, err := parseTree(command, false)
	return p, err
}

// parseTree is Parse that also returns the syntax tree, so that the walks of
// cwdEvents use the tree of the segments instead of parsing the text again.
// With quick, a command that ends in a pipe operator (pipeAtEnd) is a
// *SyntaxError without a position and without a parse: Classify reports only
// that it is one.
func parseTree(command string, quick bool) (Parsed, *syntax.File, error) {
	return parseTreeWith(command, quick, parseShell)
}

// parseTreeWith accepts the parser explicitly so its failure boundary can be
// exercised without mutable global state.
func parseTreeWith(command string, quick bool, parse func(string, syntax.LangVariant) (*syntax.File, error)) (parsed Parsed, tree *syntax.File, err error) {
	defer func() {
		if recover() != nil {
			parsed, tree, err = Parsed{}, nil, &ParserError{}
		}
	}()
	if len(command) > MaxInputBytes {
		return Parsed{}, nil, &LimitError{Limit: LimitInputBytes, Max: MaxInputBytes}
	}
	nestErr := &LimitError{Limit: LimitNesting, Max: MaxNesting}
	if bracketsTooDeep(command) {
		return Parsed{}, nil, nestErr
	}
	if quick && pipeAtEnd(command) {
		return Parsed{}, nil, &SyntaxError{}
	}
	f, err := parse(command, syntax.LangBash)
	if err != nil {
		if pipeAtEnd(command) { // the POSIX parse fails too: skip it
			return Parsed{}, nil, err
		}
		var posixErr error
		if f, posixErr = parse(command, syntax.LangPOSIX); posixErr != nil {
			return Parsed{}, nil, err
		}
	}
	if treeTooDeep(f) {
		return Parsed{}, nil, nestErr
	}
	w := walker{printer: syntax.NewPrinter(), src: command}
	w.visit(f, 0)
	if w.err != nil {
		return Parsed{}, nil, w.err
	}
	return Parsed{Segments: w.segs}, f, nil
}

func parseShell(command string, lang syntax.LangVariant) (*syntax.File, error) {
	p := syntax.NewParser(syntax.Variant(lang), syntax.KeepComments(false))
	f, err := p.Parse(strings.NewReader(command), "")
	if err == nil {
		return f, nil
	}
	// The parser's message can quote the input; keep only the position.
	var pe syntax.ParseError
	if errors.As(err, &pe) {
		return nil, &SyntaxError{Line: pe.Pos.Line(), Col: pe.Pos.Col()}
	}
	var le syntax.LangError
	if errors.As(err, &le) {
		return nil, &SyntaxError{Line: le.Pos.Line(), Col: le.Pos.Col()}
	}
	return nil, &SyntaxError{}
}

// pipeAtEnd reports whether the command ends in a pipe or list operator (|,
// || or &&), which no dialect accepts. A final | or & is text only in a
// comment, after a backslash or in a here-document, and the command has none
// of #, \ and <; in any other construct (quotes, substitutions, groups, case)
// it leaves that construct open. Parse uses it to skip the POSIX parse after
// the Bash parse failed, and Classify to skip both (the D7 input "a|a|…|").
// TestPipeAtEndNeverParses checks the claim.
func pipeAtEnd(command string) bool {
	end := strings.TrimRight(command, " \t\n")
	return (strings.HasSuffix(end, "|") || strings.HasSuffix(end, "&&")) && !strings.ContainsAny(command, "#\\<")
}

// bracketsTooDeep is a quote-aware pre-scan run before mvdan.cc/sh, whose
// parse of deep bracket nesting is superlinear: it reports whether ( and {
// nest deeper than MaxNesting outside single quotes. It over-approximates
// (double-quoted text, comments and here-document bodies count), which
// fails closed with a LimitError.
func bracketsTooDeep(s string) bool {
	if strings.Count(s, "(")+strings.Count(s, "{") <= MaxNesting {
		return false // too few to nest deeper; a count is much faster than the scan
	}
	depth := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			inSingle = c != '\''
			continue
		case c == '\\':
			i++
			continue
		case c == '\'' && !inDouble:
			inSingle = true
			continue
		case c == '"':
			inDouble = !inDouble
			continue
		}
		switch c {
		case '(', '{':
			if depth++; depth > MaxNesting {
				return true
			}
		case ')', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// treeTooDeep reports whether nesting constructs nest deeper than MaxNesting
// in the parsed tree; it bounds the keyword nesting (if, while, case, …)
// that bracketsTooDeep cannot see, and the walker's recursion.
func treeTooDeep(f *syntax.File) bool {
	depth, tooDeep := 0, false
	var counted []bool // one entry per node entered, popped by f(nil)
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if counted[len(counted)-1] {
				depth--
			}
			counted = counted[:len(counted)-1]
			return true
		}
		if tooDeep || literal(n) {
			return false
		}
		c := nests(n)
		if c {
			if depth++; depth > MaxNesting {
				tooDeep = true
				return false
			}
		}
		counted = append(counted, c)
		return true
	})
	return tooDeep
}

// literal reports whether n is a word, or a simple command of words and
// assignments, of literal and quoted text only: it holds no node that the
// walks of the tree act on (substitutions, nesting), so they need not enter it.
func literal(n syntax.Node) bool {
	switch n := n.(type) {
	case *syntax.Word:
		return literalWord(n)
	case *syntax.CallExpr:
		for _, a := range n.Assigns {
			if a.Index != nil || a.Array != nil || a.Value != nil && !literalWord(a.Value) {
				return false
			}
		}
		for _, a := range n.Args {
			if !literalWord(a) {
				return false
			}
		}
		return true
	}
	return false
}

func literalWord(wd *syntax.Word) bool {
	for _, part := range wd.Parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if _, lit := q.(*syntax.Lit); !lit {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// nests reports whether a node opens a nesting level for treeTooDeep. Lists,
// pipelines and binary expressions are flat and do not count.
func nests(n syntax.Node) bool {
	switch n.(type) {
	case *syntax.Subshell, *syntax.Block, *syntax.IfClause, *syntax.WhileClause,
		*syntax.ForClause, *syntax.CaseClause, *syntax.FuncDecl, *syntax.CoprocClause,
		*syntax.TimeClause, *syntax.LetClause, *syntax.CmdSubst, *syntax.ProcSubst,
		*syntax.ArithmCmd, *syntax.ArithmExp, *syntax.ParenArithm, *syntax.UnaryArithm,
		*syntax.TestClause, *syntax.ParenTest, *syntax.UnaryTest, *syntax.ParamExp,
		*syntax.ArrayExpr:
		return true
	}
	return false
}

// walker visits the tree once, in source order, with an explicit depth.
// inherit holds the redirections of the enclosing compound commands, which
// every segment inside them carries; inherited counts those segments.
type walker struct {
	printer   *syntax.Printer
	src       string               // the parsed text; empty when unknown
	printed   [2]map[string]string // the printed word parts by their text, unquoted and quoted
	segs      []Segment
	inherit   []Redir
	inherited int
	err       error
}

func (w *walker) visit(node syntax.Node, depth int) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if w.err != nil {
			return false
		}
		switch n := n.(type) {
		case *syntax.Redirect:
			// §6.2: here-document and here-string bodies are data. Shell
			// and interpreter body classification belongs to §6.4.
			if n.Hdoc != nil || n.Op == syntax.WordHdoc {
				return false
			}
		case *syntax.Word, *syntax.CallExpr:
			return !literal(n)
		case *syntax.Stmt:
			if isCompound(n.Cmd) && len(n.Redirs) > 0 {
				w.compound(n, depth)
				return false
			}
			w.stmt(n, depth)
		case *syntax.CmdSubst: // output goes to the substitution: no inheritance
			w.nested(n.Stmts, depth, nil)
			return false
		case *syntax.ProcSubst:
			w.nested(n.Stmts, depth, nil)
			return false
		case *syntax.Subshell:
			w.nested(n.Stmts, depth, w.inherit)
			return false
		}
		return true
	})
}

func isCompound(c syntax.Command) bool {
	switch c.(type) {
	case nil, *syntax.CallExpr, *syntax.DeclClause:
		return false
	}
	return true
}

// compound visits a compound command whose statement has redirections:
// every segment inside it carries them after the redirections of
// any enclosing compound; when no segment does (e.g. [[ … ]] > f), a <none>
// segment holds them, so that no redirection is dropped.
func (w *walker) compound(s *syntax.Stmt, depth int) {
	for _, r := range s.Redirs {
		w.visit(r, depth) // substitutions in file targets, excluding data bodies
	}
	saved, before := w.inherit, w.inherited
	w.inherit = append(slices.Clip(saved), w.redirs(s.Redirs)...)
	w.visit(s.Cmd, depth)
	if w.err == nil && w.inherited == before {
		w.add(Segment{Program: ProgramNone, Depth: depth, Redirs: slices.Clone(w.inherit)})
	}
	w.inherit = saved
}

// nested visits the statements of a substitution or subshell at depth + 1,
// with inherit as the inherited redirections.
func (w *walker) nested(stmts []*syntax.Stmt, depth int, inherit []Redir) {
	if depth+1 > MaxDepth {
		w.err = &LimitError{Limit: LimitDepth, Max: MaxDepth}
		return
	}
	saved := w.inherit
	w.inherit = inherit
	for _, s := range stmts {
		w.visit(s, depth+1)
	}
	w.inherit = saved
}

func (w *walker) redirs(rs []*syntax.Redirect) []Redir {
	if len(rs) == 0 {
		return nil
	}
	out := make([]Redir, 0, len(rs))
	for _, r := range rs {
		rd := Redir{Op: r.Op.String(), Target: w.word(r.Word)}
		if r.N != nil {
			rd.Fd = r.N.Value
		}
		if text, literal, ok := w.stdin(r); ok && literal {
			rd.Body = text
		}
		out = append(out, rd)
	}
	return out
}

// stdin returns the text of r when r is a here-document or a here-string.
// A literal here-document is returned as written: the shell that reads it
// removes the quoting.
func (w *walker) stdin(r *syntax.Redirect) (text string, literal, ok bool) {
	wd := r.Hdoc
	if r.Op.String() == "<<<" {
		wd = r.Word
	}
	if wd == nil || !strings.HasPrefix(r.Op.String(), "<<") {
		return "", false, false
	}
	text, literal = w.word(wd), isLiteral(wd)
	if literal && r.Hdoc != nil {
		text = ""
		for _, part := range wd.Parts {
			if l, isLit := part.(*syntax.Lit); isLit {
				text += l.Value
			}
		}
	}
	return text, literal, true
}

func (w *walker) add(seg Segment) {
	if len(w.segs) >= MaxSegments {
		w.err = &LimitError{Limit: LimitSegments, Max: MaxSegments}
		return
	}
	w.segs = append(w.segs, seg)
}

// stmt records the segment of a statement whose command is a simple command,
// a declaration or absent (redirections only). Compound commands without
// redirections are no segment; the walk descends into them.
func (w *walker) stmt(s *syntax.Stmt, depth int) {
	seg := Segment{Program: ProgramNone, Depth: depth}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		for _, a := range c.Assigns {
			seg.Assigns = append(seg.Assigns, w.assign(a))
		}
		if len(c.Args) > 0 {
			seg.Program = w.programWord(c.Args[0])
			seg.Dynamic = dynamicWord(c.Args[0])
			if seg.Program == "" { // e.g. '' or ""
				seg.Program = w.print(c.Args[0])
			}
			if len(c.Args) > 1 {
				seg.Args = make([]string, 0, len(c.Args)-1)
			}
			for _, a := range c.Args[1:] {
				seg.Args = append(seg.Args, w.word(a))
			}
		}
	case *syntax.DeclClause:
		seg.Program = c.Variant.Value
		for _, a := range c.Args {
			seg.Args = append(seg.Args, w.declArg(a))
		}
	case nil:
		if len(s.Redirs) == 0 {
			return
		}
	default:
		return
	}
	if len(w.inherit) > 0 {
		w.inherited++
	}
	seg.Redirs = w.redirs(s.Redirs)
	if len(w.inherit) > 0 {
		seg.Redirs = append(slices.Clone(w.inherit), seg.Redirs...)
	}
	w.add(seg)
}

func (w *walker) assign(a *syntax.Assign) Assign {
	out := Assign{}
	if a.Name != nil {
		out.Name = a.Name.Value
	}
	if a.Index != nil { // printed as NAME[index]
		el := w.print(&syntax.Assign{Naked: true, Name: a.Name, Index: a.Index})
		out.Index = strings.TrimSuffix(strings.TrimPrefix(el, out.Name+"["), "]")
	}
	switch {
	case a.Value != nil:
		out.Value = w.word(a.Value)
	case a.Array != nil:
		// Keep the source text of the array, after the first '='.
		if _, v, ok := strings.Cut(w.print(a), "="); ok {
			out.Value = v
		}
	}
	return out
}

// declArg renders one argument of export, declare, local, readonly or typeset.
func (w *walker) declArg(a *syntax.Assign) string {
	if a.Naked && a.Name == nil {
		return w.word(a.Value)
	}
	as := w.assign(a)
	if a.Index != nil {
		as.Name += "[" + as.Index + "]"
	}
	if a.Naked {
		return as.Name
	}
	op := "="
	if a.Append {
		op = "+="
	}
	return as.Name + op + as.Value
}

// dynamicWord reports whether the shell may turn wd into another word than
// its quote-removed text (Segment.Dynamic). It over-approximates: any
// unquoted {, *, ? or [ counts, which fails closed.
func dynamicWord(wd *syntax.Word) bool {
	for i, part := range wd.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if i == 0 && strings.HasPrefix(p.Value, "~") {
				return true
			}
			for j := 0; j < len(p.Value); j++ {
				switch p.Value[j] {
				case '\\':
					j++
				case '{', '*', '?', '[':
					return true
				}
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				return true
			}
		case *syntax.DblQuoted:
			if p.Dollar || !literalWord(&syntax.Word{Parts: []syntax.WordPart{p}}) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// word applies quote removal. Literal and quoted text loses its quotes and
// escapes; an expansion keeps its source text ("$HOME/a b" becomes $HOME/a b).
func (w *walker) word(wd *syntax.Word) string { return w.unquote(wd, true) }

// programWord is word for the program of a segment, where $'…' keeps its
// source text: such a program is dynamic, whatever it spells.
func (w *walker) programWord(wd *syntax.Word) string { return w.unquote(wd, false) }

func (w *walker) unquote(wd *syntax.Word, ansiC bool) string {
	if wd == nil {
		return ""
	}
	if len(wd.Parts) == 1 { // the common case, without a copy
		switch p := wd.Parts[0].(type) {
		case *syntax.Lit:
			return unescape(p.Value, false)
		case *syntax.SglQuoted:
			if !p.Dollar {
				return p.Value
			}
		}
	}
	var b strings.Builder
	for _, part := range wd.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescape(p.Value, false))
		case *syntax.SglQuoted:
			text, ok := p.Value, true
			if p.Dollar {
				text, ok = decodeANSIC(p.Value)
				ok = ok && ansiC
			}
			if !ok {
				text = w.print(p)
			}
			b.WriteString(text)
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if l, ok := q.(*syntax.Lit); ok {
					b.WriteString(unescape(l.Value, true))
				} else {
					b.WriteString(w.part(q, 1))
				}
			}
		default:
			b.WriteString(w.part(p, 0))
		}
	}
	return b.String()
}

// part prints a word part outside (quoted 0) or inside double quotes. A part
// on one line without a backslash is printed once per text: the same text in
// the same quoting parses to the same tree, which prints the same (the N5
// input of 16,000 substitutions in one word).
func (w *walker) part(n syntax.Node, quoted int) string {
	start, end := n.Pos(), n.End()
	if start.Line() != end.Line() || end.Offset() > uint(len(w.src)) || start.Offset() >= end.Offset() {
		return w.print(n)
	}
	text := w.src[start.Offset():end.Offset()]
	if strings.Contains(text, `\`) {
		return w.print(n)
	}
	if s, ok := w.printed[quoted][text]; ok {
		return s
	}
	s := w.print(n)
	if w.printed[quoted] == nil {
		w.printed[quoted] = map[string]string{}
	}
	w.printed[quoted][text] = s
	return s
}

func (w *walker) print(n syntax.Node) string {
	var b strings.Builder
	if err := w.printer.Print(&b, n); err != nil && w.err == nil {
		w.err = &SyntaxError{Line: n.Pos().Line(), Col: n.Pos().Col()}
	}
	return b.String()
}

// unescape removes backslash quoting. Outside double quotes a backslash
// quotes any character; inside them only $ ` " \ and newline. A quoted
// newline is a line continuation and disappears.
func unescape(s string, inDouble bool) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 == len(s) {
			b.WriteByte(c)
			continue
		}
		next := s[i+1]
		if inDouble && !strings.ContainsRune("$`\"\\\n", rune(next)) {
			b.WriteByte(c)
			continue
		}
		i++
		if next != '\n' {
			b.WriteByte(next)
		}
	}
	return b.String()
}

// decodeANSIC decodes the text of $'…'. ok is false, and the text empty, for
// an escape that is unknown or that shells or locales read differently:
// \c, NUL, a byte or character above 0x7f, a missing digit.
func decodeANSIC(s string) (text string, ok bool) {
	const from, to = `abeEfnrtv\'"?`, "\a\b\x1b\x1b\f\n\r\t\v\\'\"?"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i++; i == len(s) {
			return "", false
		}
		if k := strings.IndexByte(from, s[i]); k >= 0 {
			b.WriteByte(to[k])
			continue
		}
		start, digits, base := i+1, 0, 16
		switch s[i] {
		case 'x':
			digits = 2
		case 'u':
			digits = 4
		case 'U':
			digits = 8
		default: // up to three octal digits, without a letter before them
			start, digits, base = i, 3, 8
		}
		end := start
		for end < len(s) && end < start+digits && isDigit(s[end], base) {
			end++
		}
		c, err := strconv.ParseUint(s[start:end], base, 32)
		if err != nil || c == 0 || c > 0x7f {
			return "", false
		}
		b.WriteByte(byte(c))
		i = end - 1
	}
	return b.String(), true
}

// isDigit reports whether c is a digit of base 8 or 16.
func isDigit(c byte, base int) bool {
	if base == 8 {
		return '0' <= c && c <= '7'
	}
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
