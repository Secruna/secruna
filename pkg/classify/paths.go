// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// MaxExistChecks is the number of bare words per command that are checked
// for being an existing file (guard-classification §4.1, read programs).
const MaxExistChecks = 32

// Operations and sources of a PathRef.
const (
	OpRead         = "read"
	OpWrite        = "write"
	SourceArg      = "arg"      // an operand
	SourceOption   = "option"   // the value of an option
	SourceRedirect = "redirect" // the target of a redirection
	SourceCd       = "cd"       // the target of cd, pushd or popd
)

// PathRef is one path a segment names (§4.1).
type PathRef struct {
	// Path is the normalised path; empty when it is unresolved (§4.3), which
	// the raise rules treat as outside every root.
	Path string
	// Op is OpRead or OpWrite.
	Op string
	// Source is one of the Source constants.
	Source string
	// Exists is true when Scope.Normalise found the file.
	Exists bool
}

// Events of the walk that tracks the working directory.
const (
	evSegment int8 = iota // the next segment of Parse runs here; a cd in it may fail
	evAnd                 // a segment of an && chain: what follows runs only if it succeeded
	evOr                  // a segment of an || chain: what follows runs only if it failed
	evSave                // a subshell, pipeline element or substitution begins
	evRestore             // it ends: the directory is what it was at evSave
	evOpen                // an && or || chain begins
	evClose               // it ends: every state a failed or skipped part left joins
	evLoop                // a loop begins: its body runs any number of times
	evLoopEnd             // the loop ends
	evSubst               // evSave for a command or process substitution
)

// MaxCwdStates is the number of working directories a command may be in at
// one point before the directory is unresolved.
const MaxCwdStates = 8

// cwdState is one working directory the shell may be in (§4.2 step 4) and the
// directory stack of pushd. An empty dir is unresolved.
type cwdState struct {
	dir   string
	stack []string
}

// joinStates returns the union of the state sets, sorted; more than
// MaxCwdStates states become the one unresolved state.
func joinStates(sets ...[]cwdState) []cwdState {
	key := func(s cwdState) string { return s.dir + "\x00" + strings.Join(s.stack, "\x00") }
	var out []cwdState
	for _, st := range slices.Concat(sets...) {
		if !slices.ContainsFunc(out, func(o cwdState) bool { return key(o) == key(st) }) {
			out = append(out, st)
		}
	}
	if len(out) > MaxCwdStates {
		return []cwdState{{}}
	}
	slices.SortFunc(out, func(a, b cwdState) int { return strings.Compare(key(a), key(b)) })
	return out
}

// cwdWalk walks the syntax tree in the order of Parse's walker, as the stager
// of Facts does, and records where each segment stands and where the working
// directory is isolated.
type cwdWalk struct {
	ev        []int8
	iso       map[*syntax.Stmt]bool // the elements of pipelines
	mode      map[*syntax.Stmt]int8 // evAnd or evOr for a simple part of a chain
	loops     map[syntax.Node]bool  // the loops entered
	cur       *syntax.Stmt          // the isolated statement being entered
	inherit   bool                  // inside a compound command with redirections
	inherited int
}

// cwdEvents returns one segment event per segment of Parse(command), in
// order, with evSave and evRestore around every part whose cd does not leak:
// subshells, pipeline elements, background statements, substitutions and
// function bodies. Lists (;, newline), blocks and the bodies of if and case
// run in the same shell, each part possibly not at all; && and || chains are
// between evOpen and evClose, loops between evLoop and evLoopEnd.
func cwdEvents(command string) ([]int8, error) {
	f, err := parseShell(command, syntax.LangBash)
	if err != nil {
		if f, err = parseShell(command, syntax.LangPOSIX); err != nil {
			return nil, err
		}
	}
	return treeEvents(f), nil
}

// treeEvents is cwdEvents on the syntax tree f of the command.
func treeEvents(f *syntax.File) []int8 {
	w := cwdWalk{iso: map[*syntax.Stmt]bool{}, mode: map[*syntax.Stmt]int8{}, loops: map[syntax.Node]bool{}}
	w.visit(f)
	return w.ev
}

func (w *cwdWalk) visit(node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Word, *syntax.CallExpr:
			return !literal(n)
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				w.iso[n.X], w.iso[n.Y] = true, true
			}
			if n.Op == syntax.AndStmt || n.Op == syntax.OrStmt {
				w.ev = append(w.ev, evOpen)
				w.chain(n, n.Op)
				w.ev = append(w.ev, evClose)
				return false
			}
		case *syntax.WhileClause, *syntax.ForClause:
			if !w.loops[n] {
				w.loops[n] = true
				w.ev = append(w.ev, evLoop)
				w.visit(n)
				w.ev = append(w.ev, evLoopEnd)
				return false
			}
		case *syntax.Stmt:
			if (w.iso[n] || n.Background) && w.cur != n {
				w.cur = n
				w.isolated(w.inherit, func() { w.visit(n) })
				return false
			}
			return w.stmt(n)
		case *syntax.FuncDecl:
			w.isolated(w.inherit, func() { w.visit(n.Body) })
			return false
		case *syntax.CmdSubst:
			w.subst(n.Stmts)
			return false
		case *syntax.ProcSubst:
			w.subst(n.Stmts)
			return false
		case *syntax.Subshell:
			w.isolated(w.inherit, func() { w.visitAll(n.Stmts) })
			return false
		}
		return true
	})
}

// chain visits the parts of an && or || chain, the parts of a nested chain of
// the same operator as its own. A simple command that is not negated or in
// the background gets mode evAnd or evOr; any other part is evSegment.
func (w *cwdWalk) chain(n *syntax.BinaryCmd, op syntax.BinCmdOperator) {
	for _, s := range [...]*syntax.Stmt{n.X, n.Y} {
		plain := !s.Negated && !s.Background && !s.Coprocess
		if b, ok := s.Cmd.(*syntax.BinaryCmd); ok && b.Op == op && plain && len(s.Redirs) == 0 {
			w.chain(b, op)
			continue
		}
		if s.Cmd != nil && !isCompound(s.Cmd) && plain {
			w.mode[s] = evAnd
			if op == syntax.OrStmt {
				w.mode[s] = evOr
			}
		}
		w.visit(s)
	}
}

// subst visits a substitution: isolated, and opened by evSubst.
func (w *cwdWalk) subst(stmts []*syntax.Stmt) {
	at := len(w.ev)
	w.isolated(false, func() { w.visitAll(stmts) })
	w.ev[at] = evSubst
}

func (w *cwdWalk) visitAll(stmts []*syntax.Stmt) {
	for _, s := range stmts {
		w.visit(s)
	}
}

// isolated runs f between evSave and evRestore.
func (w *cwdWalk) isolated(inherit bool, f func()) {
	saved := w.inherit
	w.inherit = inherit
	w.ev = append(w.ev, evSave)
	f()
	w.ev = append(w.ev, evRestore)
	w.inherit = saved
}

// stmt mirrors walker.stmt and walker.compound: which statements are
// segments, including the <none> segment of a redirected compound command.
// It reports whether the walk descends into the statement.
func (w *cwdWalk) stmt(s *syntax.Stmt) bool {
	if !isCompound(s.Cmd) {
		if s.Cmd != nil || len(s.Redirs) > 0 {
			if w.inherit {
				w.inherited++
			}
			w.ev = append(w.ev, w.mode[s]) // evSegment unless a chain set the mode
		}
		return true
	}
	if len(s.Redirs) == 0 {
		return true
	}
	for _, r := range s.Redirs {
		w.visit(r)
	}
	saved, before := w.inherit, w.inherited
	w.inherit = true
	w.visit(s.Cmd)
	if w.inherited == before {
		w.ev = append(w.ev, evSegment)
	}
	w.inherit = saved
	return false
}

// isOptionWord reports whether w is an option: two or more characters, the
// first a dash.
func isOptionWord(w string) bool { return len(w) > 1 && w[0] == '-' }

// looksLikePath is the test of §4.1 for a word that is not an option: it
// contains "/", or starts with "." or "~", or starts with a drive letter, or
// is a UNC path. A URL is not a path.
func looksLikePath(w string) bool {
	return w != "" && !strings.Contains(w, "://") &&
		(strings.Contains(w, "/") || w[0] == '.' || w[0] == '~' || drivePath(w) || uncPath(w))
}

// uncPath reports whether w starts like a quoted UNC path: \\server\….
func uncPath(w string) bool {
	rest, ok := strings.CutPrefix(w, `\\`)
	return ok && strings.IndexByte(rest, '\\') > 0
}

// drivePath reports whether w starts with a drive letter and a colon: C:,
// C:\… (quoted), and the drive-relative C:Users… or C:..x that Git Bash quote
// removal leaves of an unquoted C:\Users\…. A drive-relative path is
// unresolved (project decision; §4.2 step 4, §4.3); Scope.Normalise
// decides. The one exception is c:~, which WIN-02 keeps as read.
func drivePath(w string) bool {
	letter := func(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }
	return len(w) >= 2 && letter(w[0]) && w[1] == ':' && w != w[:2]+"~"
}

// optionValue reads the value of option name at ws[0]: the next word, the
// text after "=", or the rest of a -ovalue word. n is the number of words
// read.
func optionValue(ws []string, name string) (value string, n int, ok bool) {
	w := ws[0]
	switch {
	case w == name && len(ws) > 1:
		return ws[1], 2, true
	case strings.HasPrefix(w, name+"="):
		return w[len(name)+1:], 1, true
	case len(name) == 2 && len(w) > 2 && strings.HasPrefix(w, name) && name[1] != '-':
		return w[2:], 1, true
	}
	return "", 1, false
}

// everyOptionValue returns the value of every occurrence of names in args, in
// order: a repeated option counts with each value, not only the first.
func everyOptionValue(args []string, names ...string) []string {
	var vs []string
	for i := 0; i < len(args); i++ {
		for _, name := range names {
			if v, n, ok := optionValue(args[i:], name); ok {
				vs, i = append(vs, v), i+n-1
				break
			}
		}
	}
	return vs
}

// rulePaths returns the words that a table paths: rule selects (§4.1). The
// alternatives of a rule are separated by "|" and the first that selects a
// word wins; "cwd" selects the working directory. ok is false for a rule this
// version does not implement: the caller then records an unresolved path.
func rulePaths(rule string, p *parsed) (words []string, ok bool) {
	n := len(p.args)
	names, isOption := strings.CutPrefix(rule, "option:")
	for _, alt := range strings.Split(names, "|") {
		switch {
		case alt == "cwd":
			words = []string{"."}
		case isOption:
			words = everyOptionValue(p.rest, alt)
		case alt == "args":
			words = p.args
		case alt == "all_but_last":
			words = p.args[:max(n-1, 0)]
		case alt == "last" || alt == "last_non_option":
			words = p.args[max(n-1, 0):]
		case alt == "first_non_option" || alt == "after_sub_first_non_option":
			words = p.args[:min(n, 1)]
		case alt == "all_but_first":
			words = p.args[min(n, 1):]
		case alt == "start_points": // find: the words before the expression; none means "."
			if words = p.run[len(p.sub):]; len(words) == 0 {
				words = []string{"."}
			}
		case alt == "non_script_args": // sed, awk: the first word is the script unless -e or -f gives it
			words = p.args[min(n, 1):]
			if slices.ContainsFunc(p.opts, func(o option) bool { return slices.ContainsFunc([]string{"-e", "-f", "--expression", "--file"}, o.is) }) {
				words = p.args
			}
		case alt == "local_args": // words without a URL scheme or a host: prefix
			for _, a := range p.args {
				if head, _, _ := strings.Cut(a, "/"); !strings.Contains(head, ":") {
					words = append(words, a)
				}
			}
		default:
			return nil, false
		}
		if len(words) > 0 {
			break
		}
	}
	return words, true
}
