// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// The shell parser of scan-engine §3.1: *.sh, *.bash, *.zsh and shell
// profiles, and the shell text inside package.json scripts, Makefile and
// justfile recipes, Taskfile commands, Dockerfile RUN, CMD, ENTRYPOINT and
// HEALTHCHECK lines, devcontainer.json and compose commands (extract_scripts.go), workflow
// run: blocks and hook or helper command strings (ShellScripts). Each script
// is parsed with
// mvdan.cc/sh/v3/syntax, the parser pkg/classify uses, in the Bash dialect, or
// POSIX for .profile and sh shebangs; it is never executed. The result is a
// list of command lines with the source line where each starts, addressed as
// line:<n>. A script that does not parse falls back to its lines with
// shell_parse_fallback (info), and its commands are marked Fallback so that
// rules cap the confidence of their hits at medium (§3.1 rule 5, §4.7).

// ShellCommand is one command line of shell text.
type ShellCommand struct {
	// Line is the 1-based line of the file where the command starts.
	Line int
	// Text is the source text of one statement (a simple command, a
	// pipeline, an && or || list, a declaration) without its terminator and
	// without the bodies of its here-documents. Statements inside functions,
	// loops, conditions, blocks and subshells are commands of their own, also
	// when time or coproc runs the compound command, as are substitutions in
	// compound headers. Compound redirections are
	// separate records. For a fallback command Text is one line of the script.
	Text string
	// Fallback is set when the script did not parse and the command is a
	// line of the lines parser.
	Fallback bool
	// Truncated is set when the text was longer than MaxLineBytes and cut, or
	// when the script is a value that was cut before it was parsed.
	Truncated bool
}

// Key returns the location key of the command, line:<n>.
func (c ShellCommand) Key() string { return "line:" + strconv.Itoa(c.Line) }

// ShellDoc is the result of the shell parser.
type ShellDoc struct {
	// Commands are the command lines in source order.
	Commands []ShellCommand
	// Fallback is set when at least one script of the file fell back to its
	// lines; the model carries it so that hits on the file are capped at
	// confidence medium.
	Fallback bool
}

// Script is shell text found in a file.
type Script struct {
	// Text uses LF line breaks.
	Text string
	// Lines holds the source line of each line of Text: Lines[i] is the
	// line of the file where line i+1 of Text is.
	Lines []int
	// POSIX selects the POSIX dialect; an sh shebang selects it too.
	POSIX bool
	// raw marks text that is not parsed because it is not known to be the
	// shell text that runs; its lines are fallback commands.
	raw bool
	// templated marks text with {{…}} interpolations of just or Task.
	templated bool
	// masked, when set, is the text to parse instead of Text, with the same
	// length and line breaks: the references to make variables are words in it.
	masked string
	// truncated marks text that is only the start of a longer value.
	truncated bool
}

// shellTemplate matches an interpolation, and the {{{{ with which just writes
// {{. It is compiled on first use.
var shellTemplate = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.Compile(`\{\{\{\{|\{\{[^\n]*?\}\}`)
})

// source returns the text to parse. The value of an interpolation is not
// known: it is replaced by a word of the same length, so that its operators
// are not taken for shell syntax and every offset is also one of Text. ok is
// false when the interpolations cannot be found.
func (s Script) source() (src string, ok bool) {
	if s.masked != "" {
		return s.masked, len(s.masked) == len(s.Text)
	}
	if !s.templated {
		return s.Text, true
	}
	template, err := shellTemplate()
	if err != nil {
		return "", false
	}
	return template.ReplaceAllStringFunc(s.Text, func(m string) string {
		return strings.Repeat("x", len(m))
	}), true
}

// NewScript returns the script of shell text taken from a value of another
// file: a workflow run: block (block true: line i of the text is line
// first+i-1 of the file) or a hook command string (block false: the whole
// text is on line first).
func NewScript(text string, first int, block bool) Script {
	text = normalizeEOL(text)
	lines := make([]int, strings.Count(text, "\n")+1)
	for i := range lines {
		lines[i] = first
		if block {
			lines[i] = first + i
		}
	}
	return Script{Text: text, Lines: lines}
}

// line returns the source line of line n of the script's text.
func (s Script) line(n int) int {
	if len(s.Lines) == 0 {
		return 1
	}
	return s.Lines[max(1, min(n, len(s.Lines)))-1]
}

// normalizeEOL turns CRLF and CR into LF, so that the shell parser counts
// lines as the lines splitter does.
func normalizeEOL(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// Shell parses one shell file or one file that contains shell text, chosen
// by its name (extractScripts). It returns the commands and the diagnostics
// (shell_parse_fallback, line_too_long, those of the JSON or YAML parser of
// a container file), or no result and the diagnostics that replace it
// (file_too_large, parse_timeout, a container file that does not parse).
func Shell(ctx context.Context, in Input) (*ShellDoc, []Diagnostic) {
	text, d, ok := lineInput(ctx, in)
	if !ok {
		return nil, []Diagnostic{d}
	}
	scripts, diags, ok := extractScripts(ctx, in, normalizeEOL(text))
	if !ok {
		return nil, diags
	}
	doc, more := ShellScripts(ctx, in, scripts)
	if doc == nil {
		return nil, more
	}
	return doc, append(diags, more...)
}

// ShellScripts parses scripts of the file of in, which is used for the
// locations of diagnostics only. It returns no result and parse_timeout when
// the budget of ctx runs out.
func ShellScripts(ctx context.Context, in Input, scripts []Script) (*ShellDoc, []Diagnostic) {
	at := Location{Unit: in.Unit, Path: in.Path}
	doc := &ShellDoc{}
	var diags []Diagnostic
	for _, s := range scripts {
		if ctx.Err() != nil {
			return nil, []Diagnostic{lineTimeout(at)}
		}
		cmds, errLine, ok := parseScript(ctx, s)
		if ctx.Err() != nil {
			return nil, []Diagnostic{lineTimeout(at)}
		}
		if !ok {
			var fd []Diagnostic
			if cmds, fd, ok = fallbackLines(ctx, at, s); !ok {
				return nil, []Diagnostic{lineTimeout(at)}
			}
			where := at
			where.Line = s.line(errLine)
			msg := "shell syntax error; the lines of the script are used instead"
			if s.raw {
				msg = "not known to be shell text; the lines of the script are used instead"
			}
			diags = append(diags, NewDiagnostic(CodeShellParseFallback, where, msg))
			diags = append(diags, fd...)
			doc.Fallback = true
		}
		for _, c := range cmds {
			c.Truncated = c.Truncated || s.truncated
			if len(c.Text) > MaxLineBytes {
				c.Text, c.Truncated = cutLine(c.Text), true
				where := at
				where.Line = c.Line
				diags = append(diags, NewDiagnostic(CodeLineTooLong, where, "command exceeds the length limit"))
			}
			doc.Commands = append(doc.Commands, c)
		}
	}
	return doc, diags
}

// fallbackLines returns the lines of a script that did not parse, numbered
// with the lines of the file, and their line_too_long warnings.
func fallbackLines(ctx context.Context, at Location, s Script) ([]ShellCommand, []Diagnostic, bool) {
	lines, diags, ok := splitLines(ctx, at, s.Text, 1, false)
	if !ok {
		return nil, nil, false
	}
	cmds := make([]ShellCommand, 0, len(lines))
	for _, l := range lines {
		cmds = append(cmds, ShellCommand{Line: s.line(l.Number), Text: l.Text, Fallback: true, Truncated: l.Truncated})
	}
	for i := range diags {
		diags[i].Line = s.line(diags[i].Line)
	}
	return cmds, diags, true
}

// shShebang reports whether the first line of text is a shebang of sh or
// dash, directly or through env.
func shShebang(text string) bool {
	first, _, _ := strings.Cut(text, "\n")
	if !strings.HasPrefix(first, "#!") {
		return false
	}
	p := runProgram(strings.Fields(first[2:]))
	return p == "sh" || p == "dash"
}

// runProgram returns the base name of the program that the words run, or "".
func runProgram(words []string) string {
	words = words[envWords(words):]
	if len(words) == 0 {
		return ""
	}
	return programBase(words[0])
}

// envWords counts the leading words that are env, its options and its
// variable assignments.
func envWords(words []string) int {
	if len(words) < 2 || programBase(words[0]) != "env" {
		return 0
	}
	n := 1
	for n < len(words) && (strings.HasPrefix(words[n], "-") || strings.Contains(words[n], "=")) {
		n++
	}
	return n
}

func programBase(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// parseScript parses one script. ok is false when it does not parse; errLine
// is then the script line of the error, or 0 when unknown.
func parseScript(ctx context.Context, s Script) (cmds []ShellCommand, errLine int, ok bool) {
	lang := syntax.LangBash
	if s.POSIX || shShebang(s.Text) {
		lang = syntax.LangPOSIX
	}
	src, ok := s.source()
	if !ok || s.raw || bracketsDeeperThan(src, MaxDepth) {
		return nil, 1, false
	}
	// Parser.StmtsSeq would let the budget be checked between statements,
	// but in v3.14.1 it yields again after the loop has stopped (a panic
	// found by FuzzShell), so the whole script is parsed at once.
	p := syntax.NewParser(syntax.Variant(lang), syntax.KeepComments(false))
	f, err := p.Parse(&shellReader{ctx: ctx, text: strings.NewReader(src)}, "")
	if err != nil {
		return nil, syntaxErrLine(err), false
	}
	bodies, shallow := heredocSpans(f, src)
	if !shallow {
		return nil, 1, false
	}
	w := &stmtWalker{script: s, bodies: bodies}
	for _, st := range f.Stmts {
		if ctx.Err() != nil {
			return nil, 0, false
		}
		w.stmt(st, 0)
	}
	return w.cmds, 0, true
}

// shellMaxStack is the call depth at which a parse is given up. The library
// parses keywords, operators and quoted brackets by recursion without a limit,
// and a stack overflow is a fatal error that no recover can catch. MaxDepth
// nested compound commands stay well below it.
const shellMaxStack = 32 * MaxDepth

var errShellNesting = errors.New("shell nesting is too deep")

// shellReader observes cancellation and the call depth while the library
// parses a single statement. Checks occur at most 4 KiB of input apart. This
// is cooperative: CPU work on already buffered input still cannot be
// interrupted here.
type shellReader struct {
	ctx  context.Context
	text *strings.Reader
}

func (r *shellReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	// The library reads on the stack of its recursion.
	var pc [1]uintptr
	if runtime.Callers(shellMaxStack, pc[:]) > 0 {
		return 0, errShellNesting
	}
	return r.text.Read(p[:min(len(p), 4096)])
}

// syntaxErrLine returns the line of a parser error, or 0. The error text is
// never used: it can quote the input.
func syntaxErrLine(err error) int {
	var pe syntax.ParseError
	if errors.As(err, &pe) {
		return int(pe.Pos.Line())
	}
	var le syntax.LangError
	if errors.As(err, &le) {
		return int(le.Pos.Line())
	}
	return 0
}

// bracketsDeeperThan over-approximates the nesting of ( and { ignoring
// quotes, before mvdan.cc/sh parses: its parse of deep bracket nesting is
// superlinear (see pkg/classify). A script over the limit falls back.
func bracketsDeeperThan(s string, limit int) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '{':
			if depth++; depth > limit {
				return true
			}
		case ')', '}':
			depth = max(0, depth-1)
		}
	}
	return false
}

// stmtWalker collects the command lines of a parsed script.
type stmtWalker struct {
	script Script
	cmds   []ShellCommand
	bodies []shellSpan
}

type shellSpan struct{ start, end uint }

// shellMaxTreeDepth bounds the syntax tree that is walked. The library parses
// && and | lists, arithmetic and [[ ]] expressions iteratively, but they form
// left-deep trees whose recursive walk can exhaust the stack (a fatal error,
// not a panic). A deeper script falls back to its lines.
const shellMaxTreeDepth = 8 * MaxDepth

// heredocSpans locates bodies and closing delimiters once for the whole
// script. Walk never enters a body: shell-looking text there is data. It
// also bounds the depth of the tree for the later walks: shallow is false,
// and the walk stops, when the tree is deeper than shellMaxTreeDepth.
func heredocSpans(f *syntax.File, text string) (spans []shellSpan, shallow bool) {
	var lastBodyEnd uint
	depth, shallow := 0, true
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			depth--
			return true
		}
		if !shallow {
			return false
		}
		if depth++; depth > shellMaxTreeDepth {
			shallow = false
			depth--
			return false
		}
		r, ok := n.(*syntax.Redirect)
		if !ok || (r.Op != syntax.Hdoc && r.Op != syntax.DashHdoc) {
			return true
		}
		var start, end uint
		if r.Hdoc != nil && len(r.Hdoc.Parts) > 0 {
			start, end = r.Hdoc.Pos().Offset(), r.Hdoc.End().Offset()
		} else {
			// An empty here-document has no body word to position. Its
			// closing delimiter follows the header's logical line, or the
			// preceding here-document when several share that header.
			start = max(shellHeaderEnd(text, r.Word.End().Offset()), lastBodyEnd)
			end = start
		}
		// <<- may strip leading tabs from the word; remove them too.
		for start > 0 && text[start-1] != '\n' {
			start--
		}
		// The word ends at the closing delimiter. Include the remainder of
		// that line so that it cannot become part of a surrounding command.
		for end < uint(len(text)) && text[end] != '\n' {
			end++
		}
		if end < uint(len(text)) {
			end++
		}
		spans = append(spans, shellSpan{start, end})
		lastBodyEnd = max(lastBodyEnd, end)
		depth-- // no f(nil) follows a false return
		return false
	})
	slices.SortFunc(spans, func(a, b shellSpan) int { return cmp.Compare(a.start, b.start) })
	return spans, shallow
}

// shellHeaderEnd finds the line after a header, skipping escaped newlines.
func shellHeaderEnd(text string, off uint) uint {
	var slashes uint
	for off < uint(len(text)) {
		c := text[off]
		off++
		if c == '\n' && slashes%2 == 0 {
			return off
		}
		if c == '\\' {
			slashes++
		} else {
			slashes = 0
		}
	}
	return off
}

// stmt descends into compound commands, at most MaxDepth deep, and records
// every other statement as one command.
func (w *stmtWalker) stmt(st *syntax.Stmt, depth int) {
	if compoundCommand(st.Cmd) && depth < MaxDepth {
		// Walking the complete command includes substitutions in loop and
		// case headers as well as statements in their bodies.
		syntax.Walk(st.Cmd, func(n syntax.Node) bool {
			if s, ok := n.(*syntax.Stmt); ok {
				w.stmt(s, depth+1)
				return false
			}
			return true
		})
		for _, r := range st.Redirs {
			w.record(r.Pos(), r.Word.End().Offset())
		}
		return
	}
	w.record(st.Pos(), stmtEnd(st))
}

// record keeps original source text except for any here-document ranges,
// including those nested inside lists, substitutions and declarations.
func (w *stmtWalker) record(pos syntax.Pos, end uint) {
	start := pos.Offset()
	if end <= start || end > uint(len(w.script.Text)) {
		return
	}
	var b strings.Builder
	i, _ := slices.BinarySearchFunc(w.bodies, start, func(span shellSpan, off uint) int {
		return cmp.Compare(span.end, off)
	})
	for _, span := range w.bodies[i:] {
		if span.end <= start {
			continue
		}
		if span.start >= end {
			break
		}
		b.WriteString(w.script.Text[start:max(start, span.start)])
		start = min(end, span.end)
	}
	b.WriteString(w.script.Text[start:end])
	text := strings.TrimRight(b.String(), " \t\n")
	if text == "" {
		return
	}
	w.cmds = append(w.cmds, ShellCommand{Line: w.script.line(int(pos.Line())), Text: text})
}

// stmtEnd is the end offset of a statement without its terminator and
// without the here-document bodies of its last command.
func stmtEnd(st *syntax.Stmt) uint {
	end := st.Pos().Offset()
	switch c := st.Cmd.(type) {
	case nil:
	case *syntax.BinaryCmd:
		end = stmtEnd(c.Y)
	default:
		end = c.End().Offset()
	}
	for _, r := range st.Redirs {
		if r.Word != nil {
			end = max(end, r.Word.End().Offset())
		}
	}
	return end
}

// compoundCommand reports whether the command's contents are emitted
// separately. Pipelines and lists remain single command records.
func compoundCommand(cmd syntax.Command) bool {
	switch c := cmd.(type) {
	case *syntax.Block, *syntax.Subshell, *syntax.IfClause, *syntax.WhileClause,
		*syntax.ForClause, *syntax.CaseClause, *syntax.FuncDecl:
		return true
	case *syntax.TimeClause:
		return c.Stmt != nil && compoundCommand(c.Stmt.Cmd)
	case *syntax.CoprocClause:
		return c.Stmt != nil && compoundCommand(c.Stmt.Cmd)
	default:
		return false
	}
}
