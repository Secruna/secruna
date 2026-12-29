// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ProgramDynamic is the program of a segment whose program word contains a
// parameter expansion or a substitution (guard-classification §6.3 step 2).
const ProgramDynamic = "<dynamic>"

// MaxWrappers is the number of wrapper levels unwrapped before Unwrap fails
// with a *LimitError (§6.3 step 4).
const MaxWrappers = 8

// LimitWrappers is the LimitError.Limit of MaxWrappers.
const LimitWrappers = "wrappers"

// Tags that unwrapping adds (§6.3 to §6.5).
const (
	TagCredentialAccess = "credential_access" //nolint:gosec // G101: a tag name, not a credential
	TagIndirection      = "indirection"
	TagInstall          = "install"
	TagNetwork          = "network"
	TagPrivilege        = "privilege"
)

// Form says how the effective program of a segment runs.
type Form string

// Forms of an effective program.
const (
	FormPlain        Form = ""              // an ordinary program
	FormAlone        Form = "alone"         // a wrapper with no command (env, sudo)
	FormQuery        Form = "query"         // command -v, command -V
	FormShellCommand Form = "shell_command" // sh -c body, watch body; Inner holds the body
	FormShellStdin   Form = "shell_stdin"   // a shell reading standard input
	FormShellFile    Form = "shell_file"    // a shell running a file
	FormEval         Form = "eval"          // eval words; Inner holds them
	FormSource       Form = "source"        // source f, . f
	FormInline       Form = "inline"        // interpreter with inline code; Inline is set
	FormModule       Form = "module"        // python -m module
	FormFile         Form = "file"          // interpreter on a file
	FormStdin        Form = "stdin"         // interpreter reading standard input
	FormVersion      Form = "version"       // --version alone
)

// Effective is one segment after unwrapping: the program that really runs.
type Effective struct {
	// Program is the effective program after wrapper removal, as a base name.
	Program string
	// Word is the word that names Program, as written (./ops/deploy for
	// Program deploy).
	Word string
	// Args are the words after the effective program.
	Args []string
	// Wrappers are the removed wrappers, outermost first.
	Wrappers []string
	// Tags are the tags unwrapping added, sorted and unique.
	Tags []string
	// Form says how Program runs.
	Form Form
	// Module is the module of FormModule.
	Module string
	// Inline is the inline code of FormInline.
	Inline *Inline
	// Inner are the unwrapped segments of a shell body, of eval words or of
	// the commands that find runs.
	Inner []Effective
	// DynamicBody says that the shell body or the eval words are not literal
	// (§6.4): an expansion, a glob or $'…' quoting is part of the text, or
	// env -S made the words, so the shell may run commands that Inner does not
	// hold. A body with an expansion is not parsed at all and has no Inner.
	DynamicBody bool
	// Depth is the nesting depth (§6.9); inner segments are one deeper.
	Depth int
	// Source is the parsed segment this was unwrapped from.
	Source Segment

	body  string         // the text of the shell body or eval words
	tree  *syntax.File   // its syntax tree; nil when the body is not literal
	words []*syntax.Word // original command words, before wrappers and quote removal
	split int            // words that env -S made of its values
}

// Unwrap parses command and unwraps every segment to its effective program
// (guard-classification §6.3 to §6.5). Shell bodies (sh -c, watch), eval
// words and the commands of find -exec are parsed and unwrapped as Inner
// segments one level deeper; the commands of find are left out when they do
// not parse or exceed a limit. On any other error the result is nil: a
// *LimitError when a §6.9 limit or MaxWrappers is exceeded at any nesting
// level, a *SyntaxError when the command or a nested body does not parse
// (positioned at the outermost body that contains the error). It never
// executes anything.
func Unwrap(command string) ([]Effective, error) {
	out, _, err := unwrapTree(command, false)
	return out, err
}

// unwrapTree is Unwrap that also returns the syntax tree of command; quick
// is the mode of parseTree.
func unwrapTree(command string, quick bool) ([]Effective, *syntax.File, error) {
	u := unwrapper{quick: quick}
	out, f, err := u.tree(command, 0)
	if err != nil {
		return nil, nil, err
	}
	return out, f, nil
}

// unwrapper counts segments and command words over all nesting levels.
type unwrapper struct {
	segments int
	words    int
	quick    bool // parseTree may report a syntax error without its position
	allWords bool // no MaxWords; the other limits still bound the work
}

// tree parses s, whose segments start at depth base, unwraps them and
// returns them with the syntax tree of s.
func (u *unwrapper) tree(s string, base int) ([]Effective, *syntax.File, error) {
	p, f, err := parseTree(s, u.quick)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Effective, 0, len(p.Segments))
	words := segmentWords(f)
	if len(words) != len(p.Segments) {
		return nil, nil, &SyntaxError{}
	}
	for i, seg := range p.Segments {
		seg.Depth += base
		if seg.Depth > MaxDepth {
			return nil, nil, &LimitError{Limit: LimitDepth, Max: MaxDepth}
		}
		if u.segments++; u.segments > MaxSegments {
			return nil, nil, &LimitError{Limit: LimitSegments, Max: MaxSegments}
		}
		if err := u.count(1 + len(seg.Args)); err != nil {
			return nil, nil, err
		}
		e, err := u.segment(seg, words[i])
		if err != nil {
			return nil, nil, err
		}
		out = append(out, e)
	}
	return out, f, nil
}

// count adds n words to the total that MaxWords bounds.
func (u *unwrapper) count(n int) error {
	if u.words += n; u.words > MaxWords && !u.allWords {
		return &LimitError{Limit: LimitWords, Max: MaxWords}
	}
	return nil
}

// nested unwraps body as the Inner segments of e. at is the first word of
// the body: a syntax error in the body is reported there, because a position
// inside the body means nothing to a reader of the whole command.
func (u *unwrapper) nested(e *Effective, body string, at *syntax.Word) error {
	if e.Depth+1 > MaxDepth {
		return &LimitError{Limit: LimitDepth, Max: MaxDepth}
	}
	inner, f, err := u.tree(body, e.Depth+1)
	e.Inner, e.body, e.tree = inner, body, f
	var se *SyntaxError
	if errors.As(err, &se) && se.Line > 0 { // no position in quick mode
		return &SyntaxError{Line: at.Pos().Line(), Col: at.Pos().Col()}
	}
	return err
}

// segmentWords mirrors walker's segment order, including substitutions in
// compound redirections and synthetic segments. Keeping the original words
// distinguishes a literal dollar from an expansion after quote removal.
func segmentWords(f *syntax.File) [][]*syntax.Word {
	var out [][]*syntax.Word
	inherit, inherited := false, 0
	var visit func(syntax.Node)
	visit = func(node syntax.Node) {
		syntax.Walk(node, func(n syntax.Node) bool {
			switch n := n.(type) {
			case *syntax.Word, *syntax.CallExpr:
				return !literal(n)
			case *syntax.Stmt:
				if isCompound(n.Cmd) {
					if len(n.Redirs) == 0 {
						return true
					}
					for _, r := range n.Redirs {
						visit(r)
					}
					saved, before := inherit, inherited
					inherit = true
					visit(n.Cmd)
					if inherited == before {
						out = append(out, nil)
					}
					inherit = saved
					return false
				}
				if n.Cmd == nil && len(n.Redirs) == 0 {
					return true
				}
				var words []*syntax.Word
				if call, ok := n.Cmd.(*syntax.CallExpr); ok {
					words = call.Args
				}
				out = append(out, words)
				if inherit {
					inherited++
				}
			case *syntax.CmdSubst, *syntax.ProcSubst:
				saved := inherit
				inherit = false
				switch n := n.(type) {
				case *syntax.CmdSubst:
					for _, st := range n.Stmts {
						visit(st)
					}
				case *syntax.ProcSubst:
					for _, st := range n.Stmts {
						visit(st)
					}
				}
				inherit = saved
				return false
			}
			return true
		})
	}
	visit(f)
	return out
}

// literalArgs checks a range in a suffix of the original arguments. Words
// rewritten by env -S cannot be proved literal here and stay opaque.
func (e *Effective) literalArgs(tail []string, from, to int) bool {
	return e.everyWord(tail, from, to, literalWord)
}

// dynamicArgs reports whether the shell may turn a word of the same range
// into another text than its quote-removed one (dynamicWord): beside the
// expansions that literalArgs refuses, a glob or $'…' quoting.
func (e *Effective) dynamicArgs(tail []string, from, to int) bool {
	return !e.everyWord(tail, from, to, func(wd *syntax.Word) bool { return !dynamicWord(wd) })
}

// everyWord reports whether tail is a suffix of the original arguments and ok
// holds for the original words of tail[from:to].
func (e *Effective) everyWord(tail []string, from, to int, ok func(*syntax.Word) bool) bool {
	off := len(e.Source.Args) - len(tail)
	if off < 0 || len(e.words) != len(e.Source.Args)+1 || !slices.Equal(e.Source.Args[off:], tail) {
		return false
	}
	for i := from; i < to; i++ {
		if !ok(e.words[off+1+i]) {
			return false
		}
	}
	return true
}

// word returns the original word of tail[i], for a tail that literalArgs
// accepted.
func (e *Effective) word(tail []string, i int) *syntax.Word {
	return e.words[len(e.words)-len(tail)+i]
}

// segment applies §6.3: remove assignments and wrappers until the effective
// program is reached, then §6.4 for shells, eval and interpreters.
func (u *unwrapper) segment(seg Segment, words []*syntax.Word) (Effective, error) {
	e := Effective{Program: seg.Program, Word: seg.Program, Depth: seg.Depth, Source: seg, words: words}
	for _, as := range seg.Assigns {
		e.sensitiveAssign(as.Name)
	}
	if seg.Program == ProgramNone {
		e.Tags = sortedSet(e.Tags)
		return e, nil
	}
	first, args := seg.Program, seg.Args // the program word and its words, without a copy
	if args == nil {
		args = []string{}
	}
	for {
		prog := programName(first)
		e.Program, e.Word, e.Args = prog, first, args
		if isLocalPath(first) { // a repository file, not the program of its base name
			e.Tags = sortedSet(append(e.Tags, TagIndirection))
			return e, nil
		}
		if prog == ProgramDynamic {
			e.Tags = append(e.Tags, TagIndirection)
			break
		}
		spec, ok := wrapperSpecFor(prog)
		if !ok {
			break
		}
		e.split = 0
		rest, viaShell, done := e.wrapper(prog, spec)
		if err := u.count(e.split); err != nil {
			return Effective{}, err
		}
		if done {
			break
		}
		if len(e.Wrappers) > MaxWrappers {
			return Effective{}, &LimitError{Limit: LimitWrappers, Max: MaxWrappers}
		}
		if viaShell {
			// watch runs its words through sh -c unless -x is given.
			e.Program, e.Args, e.Form = prog, args, FormShellCommand
			e.Wrappers = e.Wrappers[:len(e.Wrappers)-1]
			e.body, e.DynamicBody = strings.Join(rest, " "), e.dynamicArgs(rest, 0, len(rest))
			if e.literalArgs(rest, 0, len(rest)) {
				if err := u.nested(&e, e.body, e.word(rest, 0)); err != nil {
					return Effective{}, err
				}
			}
			break
		}
		first, args = rest[0], rest[1:]
	}
	if err := u.effective(&e); err != nil {
		return Effective{}, err
	}
	e.Tags = sortedSet(e.Tags)
	return e, nil
}

// wrapper skips the options of wrapper prog in e.Args and returns the words of
// the wrapped command, assignments removed. viaShell is true when the words
// are run through sh -c (watch without -x). done is true when prog is itself
// the effective program (a query, a wrapper with no command, or an option the
// entry does not list, which fails closed as FormAlone with indirection).
func (e *Effective) wrapper(prog string, spec wrapperSpec) (rest []string, viaShell, done bool) {
	args := e.Args
	i, splits := 0, 0
	for i < len(args) {
		w := args[i]
		if w == "--" {
			i++
			break
		}
		if w == "-" && slices.Contains(spec.flags, w) { // env - is env -i
			i++
			continue
		}
		if len(w) < 2 || w[0] != '-' {
			break
		}
		n, opt, val, known := spec.option(args[i:])
		if spec.has(w, spec.shell) { // sudo -s: without a command, a shell on standard input
			spec.defaultInner = "sh"
		}
		i += n
		switch {
		case !known:
			return e.opaque(spec)
		case spec.has(w, spec.query):
			e.Form = FormQuery
			return nil, false, true
		case prog == "env" && (opt == "-S" || opt == "--split-string"):
			// Only env -S splits its value into words; xargs -S takes a size.
			words, ok := splitEnv(val)
			e.split += len(words)
			if splits++; splits > MaxWrappers || !ok {
				return e.opaque(spec)
			}
			args = append(words, args[i:]...)
			i = 0
		case spec.has(w, []string{"-x", "--exec"}):
			spec.exec = true
		}
	}
	rest = args[i:]
	if skip := min(spec.positionalSkip, len(rest)); skip > 0 {
		rest = rest[skip:]
	}
	// env and sudo take every leading word with "=" after its first
	// character as an assignment, whatever the name (A.B=x is one).
	for spec.assigns && len(rest) > 0 && strings.IndexByte(rest[0], '=') > 0 {
		e.sensitiveAssign(rest[0][:strings.IndexByte(rest[0], '=')])
		rest = rest[1:]
	}
	e.Tags = append(e.Tags, spec.tags...)
	if len(rest) == 0 && spec.defaultInner != "" {
		rest = []string{spec.defaultInner}
	}
	if len(rest) == 0 {
		e.Form = FormAlone
		e.Tags = append(e.Tags, spec.aloneTags...)
		return nil, false, true
	}
	e.Wrappers = append(e.Wrappers, prog)
	return rest, spec.shellUnlessExec && !spec.exec, false
}

// splitEnv splits the value of env -S into words with env's rules for
// spaces, single quotes and double quotes. ok is false for what it does not
// interpret: an escape, a variable, a comment or an open quote.
func splitEnv(s string) (words []string, ok bool) {
	var b strings.Builder
	inWord, quote := false, byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '$' || (c == '#' && !inWord):
			return nil, false
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			inWord, quote = true, c
		case quote == 0 && strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			if inWord {
				words = append(words, b.String())
				b.Reset()
			}
			inWord = false
		default:
			b.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, b.String())
	}
	return words, quote == 0
}

// opaque ends unwrapping at a wrapper whose options are not understood: the
// wrapper is the program, FormAlone (class unknown) with indirection.
func (e *Effective) opaque(spec wrapperSpec) ([]string, bool, bool) {
	e.Form = FormAlone
	e.Tags = append(e.Tags, spec.tags...)
	e.Tags = append(e.Tags, TagIndirection)
	return nil, false, true
}

// effective applies §6.4 to the effective program.
func (u *unwrapper) effective(e *Effective) error {
	switch {
	case e.Form != FormPlain:
		return nil
	case isShell(e.Program):
		return u.shell(e)
	case e.Program == "eval":
		e.Form = FormEval
		e.Tags = append(e.Tags, TagIndirection)
		e.body, e.DynamicBody = strings.Join(e.Args, " "), e.dynamicArgs(e.Args, 0, len(e.Args))
		if len(e.Args) == 0 || !e.literalArgs(e.Args, 0, len(e.Args)) {
			return nil
		}
		return u.nested(e, e.body, e.word(e.Args, 0))
	case e.Program == "source" || e.Program == ".":
		e.Form = FormSource
		e.Tags = append(e.Tags, TagIndirection)
		return nil
	case e.Program == "find":
		u.find(e)
		return nil
	}
	if spec, ok := interpreterFor(e.Program); ok {
		return e.interpreter(spec)
	}
	return nil
}

// find reads the commands that find runs as the Inner segments of e. When
// they do not parse or exceed a limit they are left out, so that the rest of
// the command line keeps its class; the entry of find gives unknown +
// indirection in any case.
func (u *unwrapper) find(e *Effective) {
	body := findBody(e.Args)
	if body == "" {
		return
	}
	segments, words := u.segments, u.words
	inner, f, err := u.tree(body, e.Depth+1)
	if err != nil {
		u.segments, u.words = segments, words
		return
	}
	e.Inner, e.body, e.tree = inner, body, f
}

// findBody returns the commands after -exec, -execdir, -ok and -okdir in the
// arguments of find as one command line of literal words, empty when there is
// none. A command ends at ";", at "+" after "{}", or at the last word. An
// action word can also be the value of an earlier test (-name -exec), so the
// words after the last one inside a command are a command as well.
func findBody(args []string) string {
	var b strings.Builder
	add := func(words []string) {
		if len(words) > 0 {
			b.WriteString(posixQuote("", words))
			b.WriteByte(';')
		}
	}
	for i := 0; i < len(args); i++ {
		if !isFindAction(args[i]) {
			continue
		}
		start, last := i+1, i+1
		for i++; i < len(args) && args[i] != ";" && (args[i] != "+" || args[i-1] != "{}"); i++ {
			if isFindAction(args[i]) {
				last = i + 1
			}
		}
		add(args[start:i])
		if last > start {
			add(args[last:i])
		}
	}
	return b.String()
}

func isFindAction(w string) bool {
	switch w {
	case "-exec", "-execdir", "-ok", "-okdir":
		return true
	}
	return false
}

// shell applies the shell rows of §6.4.
func (u *unwrapper) shell(e *Effective) error {
	e.Tags = append(e.Tags, TagIndirection)
	cmd, stdin := false, false
	args := e.Args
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
	rest := args[min(i, len(args)):]
	switch {
	case cmd && len(rest) > 0:
		e.Form, e.body, e.DynamicBody = FormShellCommand, rest[0], e.dynamicArgs(args, i, i+1)
		if e.literalArgs(args, i, i+1) {
			return u.nested(e, e.body, e.word(args, i))
		}
	case stdin || len(rest) == 0:
		e.Form = FormShellStdin
		e.Tags = append(e.Tags, TagInstall)
	default:
		e.Form = FormShellFile
	}
	return nil
}

func isShell(p string) bool {
	switch p {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	}
	return false
}

// sensitiveAssign adds indirection for an assignment that changes how
// programs are found or loaded (§6.3 step 1).
func (e *Effective) sensitiveAssign(name string) {
	switch name {
	case "PATH", "LD_PRELOAD", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "PYTHONPATH", "NODE_OPTIONS", "BASH_ENV", "ENV":
		e.Tags = append(e.Tags, TagIndirection)
	default:
		if strings.HasPrefix(name, "DYLD_") {
			e.Tags = append(e.Tags, TagIndirection)
		}
	}
}

// isSystemDir reports whether dir is a program directory whose programs are
// the known programs of their base name (/usr/bin/curl is curl, REG-35).
func isSystemDir(dir string) bool {
	switch dir {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/opt/homebrew/bin", "/opt/homebrew/sbin", "/opt/local/bin", "/opt/local/sbin":
		return true
	}
	return false
}

// programName resolves a program word (§6.3 step 2): a word with an
// expansion or substitution is ProgramDynamic, an empty word is ” (as
// Parse renders it), otherwise the base name. A path outside the system
// program directories (./ls, bin/grep, /tmp/x/nohup) names a file the
// scanned repository may control; see isLocalPath.
func programName(w string) string {
	if w == "" {
		return "''"
	}
	if strings.ContainsAny(w, "$`") {
		return ProgramDynamic
	}
	if i := strings.LastIndexByte(w, '/'); i >= 0 && i < len(w)-1 {
		return w[i+1:]
	}
	return w
}

// isLocalPath reports whether the program word w, as written, is a path
// outside the system program directories: unwrapping adds indirection and
// never takes it for a wrapper, a shell or an interpreter, and Classify
// gives it at least unknown, whatever the entry of its base name says.
func isLocalPath(w string) bool {
	i := strings.LastIndexByte(w, '/')
	return i >= 0 && !strings.ContainsAny(w, "$`") && !isSystemDir(w[:i])
}

// wrapperSpec is one entry of the wrappers: list of §6.7.
type wrapperSpec struct {
	flags, values   []string
	attached        []string // short options whose optional value is only ever attached (xargs -i{})
	query           []string // options that make the wrapper a query
	positionalSkip  int      // operands before the command (timeout DURATION)
	assigns         bool     // env, sudo: leading NAME=value words are assignments
	numeric         bool     // nice -10: a number is a flag
	shell           []string // sudo -s, -i: flags that run a shell when no command follows
	tags            []string
	aloneTags       []string
	defaultInner    string
	shellUnlessExec bool // watch: the words run through sh -c unless -x
	exec            bool // -x seen
}

// option reads the option at ws[0] and returns the number of words it used,
// its name and its value (empty for a flag). known is false for an option
// the entry does not list, abbreviations of long options included.
func (s wrapperSpec) option(ws []string) (n int, opt, val string, known bool) {
	w := ws[0]
	takes := func(o string) (int, string, string, bool) {
		if len(ws) > 1 {
			return 2, o, ws[1], true
		}
		return 1, o, "", true
	}
	switch {
	case strings.HasPrefix(w, "--"):
		if k, v, ok := strings.Cut(w, "="); ok {
			return 1, k, v, slices.Contains(s.values, k) || slices.Contains(s.flags, k)
		}
		if slices.Contains(s.values, w) {
			return takes(w)
		}
		return 1, w, "", slices.Contains(s.flags, w)
	case slices.Contains(s.values, w):
		return takes(w)
	case slices.Contains(s.flags, w) || (s.numeric && strings.Trim(w[1:], "0123456789") == ""):
		return 1, w, "", true // a flag, or a number such as nice -10
	}
	// A cluster of short flags, possibly ending in a value option (-nu root, -oL, -0i{}).
	for j := 1; j < len(w); j++ {
		o := "-" + w[j:j+1]
		switch {
		case slices.Contains(s.values, o):
			if j+1 < len(w) {
				return 1, o, w[j+1:], true
			}
			return takes(o)
		case slices.Contains(s.attached, o):
			return 1, o, w[j+1:], true
		case !slices.Contains(s.flags, o):
			return 1, w, "", false
		}
	}
	return 1, w, "", true
}

// has reports whether the option word w holds one of the flags opts, as
// written or in a cluster before an option that takes the rest of the word.
func (s wrapperSpec) has(w string, opts []string) bool {
	if strings.HasPrefix(w, "--") {
		return slices.Contains(opts, w)
	}
	for j := 1; j < len(w); j++ {
		o := "-" + w[j:j+1]
		if slices.Contains(s.values, o) || slices.Contains(s.attached, o) {
			return false
		}
		if slices.Contains(opts, o) {
			return true
		}
	}
	return false
}

// wrapperSpecFor returns the wrapper entry of prog (§6.7 wrappers:). An
// option an entry does not list makes unwrapping stop (wrapper, opaque), so
// the entries here also list the long options and the platform options that
// the table leaves out. An option whose value is optional takes it only
// attached: a long one is a flag here (--differences=permanent), a short one
// is in attached. As a value option it would swallow the program; the table
// lists -d of watch as one.
func wrapperSpecFor(prog string) (wrapperSpec, bool) {
	switch prog {
	case "env":
		return wrapperSpec{
			values: []string{"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P", "-a", "--argv0"},
			flags: []string{
				"-", "-i", "--ignore-environment", "-0", "--null", "-v", "--debug",
				"--block-signal", "--default-signal", "--ignore-signal", "--list-signal-handling",
			},
			aloneTags: []string{TagCredentialAccess},
			assigns:   true,
		}, true
	case "command":
		return wrapperSpec{flags: []string{"-p", "-v", "-V"}, query: []string{"-v", "-V"}}, true
	case "builtin", "nohup":
		return wrapperSpec{}, true
	case "exec":
		return wrapperSpec{values: []string{"-a"}, flags: []string{"-c", "-l"}}, true
	case "time":
		return wrapperSpec{
			flags: []string{
				"-p", "-l", "-h", "-a", "-v", "-q",
				"--portability", "--append", "--verbose", "--quiet",
			},
			values: []string{"-o", "-f", "--output", "--format"},
		}, true
	case "nice":
		return wrapperSpec{values: []string{"-n", "--adjustment"}, numeric: true}, true
	case "ionice":
		return wrapperSpec{values: []string{"-c", "-n", "--class", "--classdata"}, flags: []string{"-t", "--ignore"}}, true
	case "timeout":
		return wrapperSpec{
			values:         []string{"-s", "-k", "--signal", "--kill-after"},
			flags:          []string{"--preserve-status", "-p", "--foreground", "-f", "-v", "--verbose"},
			positionalSkip: 1,
		}, true
	case "stdbuf":
		return wrapperSpec{values: []string{"-i", "-o", "-e", "--input", "--output", "--error"}}, true
	case "caffeinate":
		return wrapperSpec{flags: []string{"-d", "-i", "-m", "-s", "-u"}, values: []string{"-t", "-w"}}, true
	case "sudo":
		return wrapperSpec{
			values: []string{
				"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-D", "-R", "-T", "-c", "-a",
				"--user", "--group", "--host", "--prompt", "--close-from", "--other-user", "--role", "--type",
				"--chdir", "--chroot", "--command-timeout", "--login-class", "--auth-type",
			},
			flags: []string{
				"-E", "-H", "-n", "-S", "-i", "-s", "-k", "-b", "-P", "-A", "-N", "-B",
				"--preserve-env", "--set-home", "--non-interactive", "--stdin", "--login", "--shell",
				"--reset-timestamp", "--background", "--preserve-groups", "--askpass", "--no-update", "--bell",
			},
			shell:   []string{"-s", "-i", "--shell", "--login"},
			tags:    []string{TagPrivilege},
			assigns: true,
		}, true
	case "doas":
		return wrapperSpec{values: []string{"-u", "-C", "-a"}, flags: []string{"-n", "-s"}, shell: []string{"-s"}, tags: []string{TagPrivilege}}, true
	case "xargs":
		return wrapperSpec{
			values: []string{
				"-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-J", "-R", "-S",
				"--max-args", "--max-procs", "--delimiter", "--arg-file", "--max-chars",
				"--process-slot-var",
			},
			flags: []string{
				"-0", "-r", "-t", "-p", "-x", "-o",
				"--null", "--no-run-if-empty", "--verbose", "--interactive", "--exit", "--open-tty",
				"--replace", "--max-lines", "--eof", "--show-limits",
			},
			attached:     []string{"-i", "-l", "-e"},
			tags:         []string{TagIndirection},
			defaultInner: "echo",
		}, true
	case "watch":
		return wrapperSpec{
			values: []string{"-n", "--interval", "-q", "--equexit", "-s", "--shotsdir"},
			flags: []string{
				"-t", "-x", "-e", "-g", "-b", "-c", "-p", "-w", "-r", "-C", "-f",
				"--exec", "--differences", "--no-title", "--beep", "--errexit", "--chgexit", "--color",
				"--precise", "--no-wrap", "--no-rerun", "--no-color", "--follow",
			},
			attached:        []string{"-d"},
			tags:            []string{TagIndirection},
			shellUnlessExec: true,
		}, true
	}
	return wrapperSpec{}, false
}

// sortedSet returns the sorted unique elements of s, nil when s is empty.
func sortedSet(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}
