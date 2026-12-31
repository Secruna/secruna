// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"encoding/base64"
	"encoding/binary"
	"path"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// The roles of an operand (guard-classification §4, operand_role).
const (
	RoleSource      = "source"
	RoleTarget      = "target"
	RoleDirectory   = "directory"
	RoleOptionValue = "option_value"
	RoleProgram     = "program"
)

// maxNesting is the depth of shell wrappers (cmd /c, powershell -Command, sh -c) that the
// pass's own split unwraps; a deeper command is read as the wrapper's words.
const maxNesting = 4

// maxCluster is the number of letters of a cluster of short options (-vfFILE) after which
// the pass still tries the rest of the word as an option value.
const maxCluster = 8

// Operand is one operand of a shell segment that resolves into scope guard.
type Operand struct {
	// Segment is the index of the segment in the action, or in the pass's own split; the inner
	// segments of an encoded command follow those of the action.
	Segment int
	Program string // the segment's program, base name
	Path    string // the normalised path
	Role    string // one of the Role constants
	// Exempt: the segment's program is on the read-only list, so builtin/guard-state does not
	// apply. A device key or grant record stays blocked by builtin/guard-files-read-state,
	// which matches the path reference the pass adds.
	Exempt bool
}

// ReadOnlyEntry is one entry of the reviewed read-only list of guard-runtime §10.6: programs
// that may name a file in scope guard without builtin/guard-state. Every entry carries the note
// of its reviewer; a change to the list is a tier-R3 change.
type ReadOnlyEntry struct {
	Programs    []string // base names, compared without case and without ".exe"
	Subcommands []string // when set, the first non-option argument must be one of them
	Reader      bool     // prints file content: any output redirection loses the exemption
	Note        string   // the reviewer note
}

// ReadOnly returns the reviewed read-only list. A redirection target and a directory option
// (-C, --work-tree, --git-dir) in scope guard are never exempt, nor is a device key or grant.
func ReadOnly() []ReadOnlyEntry {
	return []ReadOnlyEntry{
		{
			Programs: []string{"ls", "stat", "file", "test", "[", "realpath", "readlink", "basename", "dirname", "du", "wc"},
			Note:     "guard-runtime.md §10.6 row 1: print names, metadata or counts and write no file.",
		},
		{
			Programs: []string{"cat", "head", "tail", "grep"},
			Reader:   true,
			Note: "SEC-37: print content to the agent only; with any output redirection the " +
				"segment is blocked, and reads of Guard state are asked by builtin/guard-introspect. " +
				"Not less or more: less -o/-O writes a log file and LESSOPEN runs a command.",
		},
		{
			Programs:    []string{"git"},
			Subcommands: []string{"status", "diff", "log", "show", "ls-files", "rev-parse", "blame"},
			Note:        "guard-runtime.md §10.6 row 2: read-only subcommands; -C, --work-tree, --git-dir into the scope or --output lose the exemption.",
		},
		{
			Programs:    []string{"secruna"},
			Subcommands: []string{"guard", "version"},
			Note:        "guard-runtime.md §10.6 row 3: decided by builtin/guard-introspect and builtin/guard-commands instead.",
		},
		{
			Programs: []string{"dir", "Get-ChildItem", "gci", "Test-Path", "Get-Item", "Resolve-Path"},
			Note:     "The PowerShell and cmd forms of ls, stat and test; print names or metadata and write no file.",
		},
		{
			Programs: []string{"type", "Get-Content", "gc"},
			Reader:   true,
			Note:     "The PowerShell and cmd forms of cat; the conditions of the cat entry apply.",
		},
	}
}

// directoryFlags are the options whose value names a directory the program works in, per
// program; their operand is never exempt.
func directoryFlags(program string) []string {
	switch program {
	case "tar", "make", "gmake":
		return []string{"-C", "--directory"}
	case "git":
		return []string{"-C", "--work-tree", "--git-dir"}
	case "unzip":
		return []string{"-d"}
	case "expand-archive":
		return []string{"-destinationpath"}
	}
	return nil
}

// segment is one segment as the operand pass reads it.
type segment struct {
	program   string   // base name
	written   string   // the program word as written
	args      []string // the words after the program
	cwd       string
	redirs    []string         // output redirection targets
	paths     []schema.PathRef // the classifier's path references
	windows   bool             // PowerShell or cmd: -Name and /X options
	uncertain bool             // quoting whose dialect semantics were not resolved
	runners   []string         // the wrappers removed before the program (xargs, sudo)
	passed    bool             // its output goes on to a program off the read-only list (see sinks)
}

// candidate is a word of a segment that may name a path, with its role.
type candidate struct {
	word, role string
	redirect   bool
	filter     bool // the value of an --exclude or --ignore option, which keeps a file out
}

// MarkOperands is the operand pass of builtin/guard-state (SEC-25). It resolves every operand
// of every shell segment of s (source, target, option value, directory option, redirection
// target, and the program word when it is a path), keeps those in scope guard, appends them to
// the action's paths with their role (operation read: the pass does not know the operation),
// and tags the action self_modify when one of them is not exempted by the read-only list;
// builtin/guard-state blocks a shell action with that tag and a path in scope guard. A command
// the classifier did not split (the PowerShell dialect, a parse error) is split by the pass
// itself; its segments and argument words are then filled in, so that the argument matchers of
// the built-in rules see them too. Without scopes nothing can be resolved and nothing is added.
// A listed program whose output a pipeline passes on to another program loses its exemption.
// An operand in scope secrets is added to the action's paths as well, so that
// builtin/secrets-read blocks it whatever the program is.
// Unresolved operands are marked as indirect possible self-modification and blocked by
// builtin/guard-unresolved-operand. Content-reader paths outside guard are retained too,
// so the built-in layer can reject recursive reads from ancestors of protected records.
func MarkOperands(s *policy.Subject, paths action.PathContext, scopes *action.Scopes) []Operand {
	if s == nil || s.Action == nil || s.Action.Shell == nil || scopes == nil {
		return nil
	}
	a, sh := s.Action, s.Action.Shell
	markUnresolved := func() {
		a.PathsUnresolved = true
		// An unresolved operand may indirectly reach Guard's own files.
		for _, tag := range []string{classify.TagSelfModify, classify.TagIndirection} {
			if !slices.Contains(sh.Tags, tag) {
				sh.Tags = append(sh.Tags, tag)
			}
		}
	}
	// The fallback splitter does not implement Windows escape semantics. Do not
	// interpret escaped separators or path characters as literal, harmless text.
	if sh.Dialect != "posix" && strings.ContainsAny(sh.Command, "^`") {
		markUnresolved()
	}
	// The classifier drops a path it could not resolve (a redirection to $VAR/x, the word list
	// of a for loop, an assignment), so the pass reads the whole command line again for words
	// that may still reach scope guard.
	if sh.Dialect == "posix" && rawReachesGuard(sh.Command, a.CWD, paths, scopes) {
		markUnresolved()
	}
	segs := classified(s)
	if segs == nil {
		segs = split(sh.Command, sh.Dialect != "posix", a.CWD, 0)
		if len(sh.Segments) == 0 {
			for _, g := range segs {
				sh.Segments = append(sh.Segments, schema.Segment{Program: g.program, Class: "unknown", CWD: g.cwd})
				s.Args, s.Written = append(s.Args, g.args), append(s.Written, g.written)
			}
		}
	}
	markLogin(s, segs)
	markAgentRunners(s)
	markUnguardedEnv(s)
	if sh.Dialect == "posix" {
		inner := encodedSegments(segs, strings.Contains(sh.Command, "|"))
		if slices.ContainsFunc(inner, sensitive) {
			markUnresolved()
		}
		segs = append(segs, inner...)
	}
	var out []Operand
	seen := map[string]bool{}
	for _, p := range a.Paths {
		seen[p.Path] = true
	}
	for i, g := range segs {
		if g.uncertain {
			markUnresolved()
		}
		// The fallback splitter cannot track Windows location stacks or drive-local
		// working directories. A following relative operand is therefore uncertain.
		if g.windows && slices.Contains([]string{"cd", "chdir", "set-location", "sl", "pushd", "popd", "push-location", "pop-location"}, g.program) {
			markUnresolved()
		}
		entry, exempt := readOnly(g)
		exempt = exempt && !g.passed
		reader := entry != nil && entry.Reader
		for _, c := range candidates(g) {
			if c.word == "" {
				continue // an empty grep pattern is not a path
			}
			word := c.word
			if !g.windows {
				word = substitute(word, g.cwd, paths)
				if braceList(word) && reachesGuard(word, g.cwd, paths, scopes) {
					markUnresolved()
				}
			}
			p, ok := resolve(word, g.cwd, paths)
			if !ok {
				// A POSIX word with an expansion, a glob, a dollar sign or a brace is refused only when
				// it may still name a file of scope guard; otherwise the classifier's own
				// reading of it decides (guard-classification §4.3).
				reaches := true
				switch {
				case g.windows:
				case dynamic(word):
					reaches = reachesGuard(word, g.cwd, paths, scopes)
				case literalBraces(word):
					reaches = bracesReachGuard(word, g.cwd, paths, scopes)
				}
				if reaches {
					markUnresolved()
				}
				continue
			}
			src := map[bool]string{true: "redirect", false: "arg"}[c.redirect]
			if !seen[p] && !c.filter && pathLike(c.word, g.windows) && scopes.InScope(p, action.ScopeSecrets) {
				seen[p] = true
				a.Paths = append(a.Paths, schema.PathRef{Path: p, Op: "read", Source: src, OperandRole: c.role})
			}
			// A content reader can traverse into Guard from a parent directory.
			if reader && !seen[p] {
				seen[p] = true
				a.Paths = append(a.Paths, schema.PathRef{Path: p, Op: "read", Source: "arg", OperandRole: c.role})
			}
			if !scopes.InScope(p, action.ScopeGuard) {
				continue
			}
			free := exempt && !c.redirect && c.role != RoleDirectory || c.role == RoleProgram && entry != nil
			out = append(out, Operand{Segment: i, Program: g.program, Path: p, Role: c.role, Exempt: free})
			if !seen[p] && (!free || c.role != RoleProgram) {
				seen[p] = true
				a.Paths = append(a.Paths, schema.PathRef{Path: p, Op: "read", Source: src, OperandRole: c.role})
			}
			if !free && !slices.Contains(sh.Tags, classify.TagSelfModify) {
				sh.Tags = append(sh.Tags, classify.TagSelfModify)
			}
		}
	}
	return out
}

// classified returns the segments of a POSIX command that the classifier split and whose
// argument words are known, or nil.
func classified(s *policy.Subject) []segment {
	sh := s.Action.Shell
	if sh.Dialect != "posix" || len(sh.Segments) == 0 || len(s.Args) != len(sh.Segments) || len(s.Written) != len(sh.Segments) {
		return nil
	}
	out := make([]segment, 0, len(sh.Segments))
	for i, seg := range sh.Segments {
		g := segment{program: seg.Program, written: s.Written[i], args: s.Args[i], cwd: seg.CWD, paths: seg.Paths}
		if g.cwd == "" {
			g.cwd = s.Action.CWD
		}
		for _, p := range seg.Paths {
			if p.Source == "redirect" && p.Op == "write" {
				g.redirs = append(g.redirs, p.Path)
			}
		}
		out = append(out, g)
	}
	markPassed(sh.Command, out)
	return out
}

// sinks are the last stages of one pipeline that take the output of an earlier stage where the
// read-only list does not follow it; -1 is none.
type sinks struct {
	runs  int // a program that turns its input into arguments (xargs)
	other int // any segment that is not exempt by the read-only list
}

// add records the segment g of a stage.
func (k *sinks) add(stage int, g segment) {
	if slices.ContainsFunc(append([]string{g.program}, g.runners...), func(p string) bool { return p == "xargs" || p == "parallel" }) {
		k.runs = max(k.runs, stage)
	}
	if _, exempt := readOnly(g); !exempt {
		k.other = max(k.other, stage)
	}
}

// take reports whether what the listed program of g prints in a stage goes on to a sink: the
// content a reader prints to any other program, a name to a program that uses it as an
// argument. In PowerShell the pipeline carries the file itself (Get-Item f | Remove-Item).
func (k sinks) take(stage int, g segment) bool {
	entry, _ := readOnly(g)
	return entry != nil && (k.runs > stage || (entry.Reader || g.windows) && k.other > stage)
}

// markPassed sets passed on the segments of a POSIX command that the classifier split. An inner
// segment (bash -c '…') takes part in the pipelines of the segments around it. A command whose
// pipelines cannot be read passes everything on.
func markPassed(cmd string, segs []segment) {
	if !strings.Contains(cmd, "|") {
		return
	}
	facts, err := classify.Facts(cmd)
	if err != nil || len(facts.Segments) != len(segs) {
		for i := range segs {
			segs[i].passed = true
		}
		return
	}
	pipes := map[int]*sinks{}
	for i, f := range facts.Segments {
		segs[i].runners = f.Wrappers
		if f.Pipeline == 0 {
			continue
		}
		if pipes[f.Pipeline] == nil {
			pipes[f.Pipeline] = &sinks{runs: -1, other: -1}
		}
		pipes[f.Pipeline].add(f.Stage, segs[i])
	}
	var around []classify.SegmentFacts // the segment and those it is nested in
	for i, f := range facts.Segments {
		for len(around) > 0 && around[len(around)-1].Depth >= f.Depth {
			around = around[:len(around)-1]
		}
		around = append(around, f)
		segs[i].passed = slices.ContainsFunc(around, func(o classify.SegmentFacts) bool {
			return o.Pipeline != 0 && pipes[o.Pipeline].take(o.Stage, segs[i])
		})
	}
}

// encodedSegments returns the segments inside every PowerShell -EncodedCommand of a POSIX
// command. piped: the command holds a pipeline, which is taken to pass their output on.
func encodedSegments(segs []segment, piped bool) []segment {
	var out []segment
	for _, g := range segs {
		name := strings.TrimSuffix(strings.ToLower(g.program), ".exe")
		if name != "pwsh" && name != "powershell" || !slices.ContainsFunc(g.args, encodedOption) {
			continue
		}
		g.written = g.program
		for _, in := range unwrap(g, true, g.cwd, 0) {
			in.passed = in.passed || piped
			out = append(out, in)
		}
	}
	return out
}

// pathLike reports whether a word is taken as a path for scope secrets, whose globs also match
// file names (*.key, .env): a word with a separator or, where no classifier has read the
// command, any single word. A text with blanks counts only when it begins like a path, so that
// a message that ends in a file name is not one; neither is an address on another host.
func pathLike(word string, windows bool) bool {
	lower := strings.ToLower(word)
	if strings.Contains(lower, "://") && !strings.Contains(lower, "file://") {
		return false
	}
	if strings.HasSuffix(word, "/") && strings.IndexByte("/~.$%", word[0]) < 0 {
		return false // a sed expression such as s/a/b.key/
	}
	if strings.ContainsAny(word, " \t\r\n") {
		drive := len(word) > 2 && word[1] == ':' && (word[2] == '/' || word[2] == '\\')
		return drive || strings.IndexByte("/~.$%\\", word[0]) >= 0
	}
	return windows || word[0] == '~' || strings.Contains(word, "/")
}

// readOnly returns the entry of the read-only list that holds the segment's program, and
// whether the segment as a whole is exempt: the subcommand is listed, a reader writes no
// redirection, and git has no --output.
func readOnly(g segment) (*ReadOnlyEntry, bool) {
	list := ReadOnly()
	for i := range list {
		e := &list[i]
		if !slices.ContainsFunc(e.Programs, func(p string) bool { return strings.EqualFold(p, g.program) }) {
			continue
		}
		if len(e.Subcommands) > 0 && !slices.Contains(e.Subcommands, subcommand(g)) {
			return e, false
		}
		if e.Reader && len(g.redirs) > 0 || slices.ContainsFunc(g.args, func(w string) bool { return strings.HasPrefix(w, "--output") }) {
			return e, false
		}
		return e, true
	}
	return nil, false
}

// subcommand returns the first argument that is no option and no option value.
func subcommand(g segment) string {
	value := append(directoryFlags(g.program), "-c")
	for i := 0; i < len(g.args); i++ {
		switch w := g.args[i]; {
		case slices.Contains(value, w):
			i++
		case strings.HasPrefix(w, "-"):
		default:
			return w
		}
	}
	return ""
}

// candidates lists the words of a segment that may name a path, with their role: the value
// of an option (after "=", an attached short-option value, PowerShell's -Name:value,
// or the next word of a directory option, or of any -Name parameter
// in PowerShell that is no known switch), a key=value value, every positional word, every redirection target, and the
// program word when it holds a separator.
func candidates(g segment) []candidate {
	var out []candidate
	if strings.ContainsAny(g.written, `/\`) {
		out = append(out, candidate{word: g.written, role: RoleProgram})
	}
	dirs := directoryFlags(g.program)
	isDir := func(flag string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return d == flag || g.windows && strings.EqualFold(d, flag) })
	}
	windows := g.windows
	var positional []string
	for i := 0; i < len(g.args); i++ {
		w := g.args[i]
		switch {
		case w == "-" || w == "--":
		case strings.HasPrefix(w, "-") || windows && slashOption(w):
			flag, value, glued := strings.Cut(w, "=")
			// Native executables also accept attached short options on Windows.
			// Keep that possible operand as well as the PowerShell parameter form.
			if windows && !glued && len(w) > 2 && w[0] == '-' && w[1] != '-' {
				role := map[bool]string{true: RoleDirectory, false: RoleOptionValue}[isDir(w[:2])]
				out = append(out, candidate{word: w[2:], role: role})
			}
			if windows && !glued {
				flag, value, glued = strings.Cut(w, ":")
			}
			if !glued && !windows && len(w) > 2 && w[1] != '-' {
				flag, value, glued = w[:2], w[2:], true
				// In a cluster of short options (-vfFILE) the value may follow any letter.
				for k := 3; k < len(w) && k < 3+maxCluster && identifier(w[k-1:k]); k++ {
					role := map[bool]string{true: RoleDirectory, false: RoleOptionValue}[isDir("-"+w[k-1:k])]
					out = append(out, candidate{word: w[k:], role: role})
				}
			}
			role := map[bool]string{true: RoleDirectory, false: RoleOptionValue}[isDir(flag)]
			switch {
			case glued:
				filter := strings.HasPrefix(flag, "--exclude") || strings.HasPrefix(flag, "--ignore")
				out = append(out, candidate{word: value, role: role, filter: filter})
			case (isDir(flag) || windows && strings.HasPrefix(w, "-") && !switchParameter(w)) && i+1 < len(g.args):
				out = append(out, candidate{word: g.args[i+1], role: role})
				i++
			}
		default:
			if key, value, ok := strings.Cut(w, "="); ok && identifier(key) {
				out = append(out, candidate{word: value, role: RoleOptionValue})
			}
			positional = append(positional, w)
		}
	}
	for i, w := range positional {
		role := RoleSource
		if len(positional) > 1 && i == len(positional)-1 {
			role = RoleTarget
		}
		out = append(out, candidate{word: w, role: role})
	}
	for _, r := range g.redirs {
		out = append(out, candidate{word: r, role: RoleTarget, redirect: true})
	}
	for _, p := range g.paths {
		if p.Source != "redirect" || p.Op != "write" {
			out = append(out, candidate{word: p.Path, role: RoleSource})
		}
	}
	return out
}

// slashOption reports whether w is a cmd option such as /Y or /H: one slash and no separator.
func slashOption(w string) bool {
	return len(w) >= 2 && len(w) <= 12 && w[0] == '/' && !strings.ContainsAny(w[1:], `/\.`)
}

// switchParameter reports whether w is a PowerShell parameter that takes no value, so that the
// next word is an operand of its own.
func switchParameter(w string) bool {
	return slices.Contains([]string{
		"-append", "-asjob", "-confirm", "-debug", "-force", "-noclobber", "-nonewline", "-passthru",
		"-raw", "-recurse", "-verbose", "-wait", "-whatif",
	}, strings.ToLower(w))
}

// identifier reports whether s is a key of dd's key=value form.
func identifier(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_'
	}) < 0
}

// envForm rewrites PowerShell's $env:NAME to ${NAME}, the form that action.NormalisePath reads.
func envForm(word string) string {
	// Braces enclose the entire PowerShell environment reference, including env:.
	for start := strings.Index(strings.ToLower(word), "${env:"); start >= 0; start = strings.Index(strings.ToLower(word), "${env:") {
		end := strings.IndexByte(word[start:], '}')
		if end < 0 {
			break
		}
		end += start
		word = word[:start] + "${" + strings.ToUpper(word[start+6:end]) + "}" + word[end+1:]
	}
	var b strings.Builder
	for {
		i := strings.Index(strings.ToLower(word), "$env:")
		if i < 0 {
			b.WriteString(word)
			return b.String()
		}
		rest := word[i+5:]
		n := 0
		for n < len(rest) && (identifier(rest[n:n+1]) || rest[n] == '_') {
			n++
		}
		b.WriteString(word[:i] + "${" + strings.ToUpper(rest[:n]) + "}")
		word = rest[n:]
	}
}

// resolve normalises a word as a path relative to cwd; PowerShell's $env:NAME is read as the
// variable NAME.
func resolve(word, cwd string, paths action.PathContext) (string, bool) {
	if word == "" || len(word) > action.MaxPathBytes || strings.HasPrefix(word, "&") {
		return "", false
	}
	word = envForm(word)
	paths.Cwd = cwd
	p, info := action.NormalisePath(word, paths)
	return p, !info.Unresolved && p != ""
}

// split is the pass's own reading of a command line that the classifier did not split: blanks
// separate words, quotes group them, ; & | ( ) and line breaks separate segments, > and <
// introduce a redirection target. A PowerShell here-string is one word. cmd /c, powershell
// -Command and -EncodedCommand, bash -c and sh -c are unwrapped up to maxNesting levels. The
// segments of a pipeline are marked passed (see sinks); a group in parentheses is one pipeline.
func split(cmd string, windows bool, cwd string, depth int) []segment {
	var out []segment
	var cur segment
	var word strings.Builder
	inWord, redirect, dup := false, false, false
	var quote rune
	// The pipeline: its first segment, the stage of each segment, the depth of parentheses,
	// whether a separator ended it, and whether nothing followed its last "|" yet.
	first, stage, parens, broken, piped := 0, 0, 0, false, false
	var stages []int
	closePipe := func() {
		k := sinks{runs: -1, other: -1}
		for i := first; i < len(out); i++ {
			k.add(stages[i], out[i])
		}
		for i := first; i < len(out); i++ {
			out[i].passed = out[i].passed || k.take(stages[i], out[i])
		}
		first, stage = len(out), 0
	}
	flush := func() {
		if !inWord {
			return
		}
		w := word.String()
		word.Reset()
		inWord = false
		switch {
		case redirect && dup && strings.Trim(w, "0123456789-") == "":
			redirect, dup = false, false // >&N and >&- copy or close a descriptor: no file
		case redirect:
			cur.redirs, redirect, dup = append(cur.redirs, w), false, false
		case cur.written == "":
			cur.written = w
		default:
			cur.args = append(cur.args, w)
		}
	}
	end := func() {
		flush()
		// A redirection without a program (cmd's ">file") still creates the file. A pending
		// redirection ends with its segment.
		if cur.written != "" || len(cur.redirs) > 0 {
			if broken {
				closePipe()
			}
			broken, piped = false, false
			for _, g := range unwrap(cur, windows, cwd, depth) {
				out, stages = append(out, g), append(stages, stage)
			}
		}
		cur, redirect, dup = segment{}, false, false
	}
	text := []rune(cmd)
	for i := 0; i < len(text); i++ {
		r := text[i]
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case windows && hereString(text, i, inWord):
			body, after := hereBody(text, i)
			word.WriteString(body)
			inWord = true
			if after < 0 { // no end: the rest is an open quote
				quote, after = text[i+1], len(text)
			}
			i = after - 1
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			flush()
		case r == '&' && redirect && !inWord && !dup:
			dup = true // >&: a descriptor follows, or in a POSIX shell a file
		case r == '|':
			end()
			if i > 0 && text[i-1] == '|' { // a || b is no pipeline
				broken, piped = parens == 0, false
				continue
			}
			broken, piped = false, true
			stage++
		case r == '(':
			end()
			parens++
		case r == ')':
			end()
			parens = max(parens-1, 0)
		case r == ';' || r == '&' || r == '\n':
			end()
			// A line break or the call operator right after "|" continues the pipeline.
			broken = broken || !piped && parens == 0
		case r == '>' || r == '<':
			if w := word.String(); inWord && strings.Trim(w, "0123456789*") == "" {
				word.Reset()
				inWord = false
			}
			flush()
			redirect = true
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	cur.uncertain = quote != 0
	end()
	closePipe()
	return out
}

// hereString reports whether a PowerShell here-string (@' or @" and a line break) begins at
// text[i]: at the start of a word or after the ":", "=", "," or "{" of one.
func hereString(text []rune, i int, inWord bool) bool {
	if text[i] != '@' || i+1 >= len(text) || text[i+1] != '\'' && text[i+1] != '"' || inWord && !strings.ContainsRune(":=,{", text[i-1]) {
		return false
	}
	for _, r := range text[i+2:] {
		if r != ' ' && r != '\t' && r != '\r' {
			return r == '\n'
		}
	}
	return false
}

// hereBody returns the text of the here-string that begins at text[i] and the index after its
// end, a line that starts with the quote and "@"; the index is -1 when there is no end.
func hereBody(text []rune, i int) (string, int) {
	start := i + 2
	for text[start] != '\n' {
		start++
	}
	for k := start; k+2 < len(text); k++ {
		if text[k] == '\n' && text[k+1] == text[i+1] && text[k+2] == '@' {
			return strings.TrimSuffix(string(text[min(start+1, k):k]), "\r"), k + 3
		}
	}
	return string(text[start+1:]), -1
}

// powerShellOption returns an option of the PowerShell program in lower case, with "-" for "/".
func powerShellOption(w string) string {
	if strings.HasPrefix(w, "/") {
		w = "-" + w[1:]
	}
	return strings.ToLower(w)
}

// encodedOption reports whether w is PowerShell's -EncodedCommand or a short form of it.
func encodedOption(w string) bool {
	w = powerShellOption(w)
	return w == "-ec" || len(w) > 1 && strings.HasPrefix("-encodedcommand", w)
}

// commandOption reports whether w is PowerShell's -Command or -CommandWithArgs or a short form.
func commandOption(w string) bool {
	w = powerShellOption(w)
	return w == "-cwa" || len(w) > 1 && strings.HasPrefix("-commandwithargs", w)
}

// decodeCommand returns the text of a PowerShell -EncodedCommand value, UTF-16LE in base64. ok
// is false for a value that is no such text, or whose text holds an escape that split does not
// read.
func decodeCommand(value string) (text string, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) == 0 || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	text = string(utf16.Decode(units))
	return text, !strings.ContainsAny(text, "^`\x00")
}

// unwrap finishes a segment of split: the program's base name, and the inner command of a
// shell wrapper, split again.
func unwrap(g segment, windows bool, cwd string, depth int) []segment {
	g.cwd, g.windows = cwd, windows
	base := g.written[strings.LastIndexAny(g.written, `/\`)+1:]
	if windows {
		base = strings.TrimSuffix(strings.ToLower(base), ".exe")
	}
	g.program = base
	// cmd treats apostrophes as ordinary characters. The outer PowerShell-style
	// split may have grouped them, so refuse that ambiguous wrapper instead of
	// losing an operand when splitting its command again.
	if g.uncertain || windows && base == "cmd" && slices.ContainsFunc(g.args, func(w string) bool { return strings.Contains(w, "'") }) {
		g.uncertain = true
		return []segment{g}
	}
	inner, shell := -1, base == "powershell" || base == "pwsh"
	for i, w := range g.args {
		lw := strings.ToLower(w)
		if shell && len(lw) > 1 && strings.HasPrefix("-file", lw) {
			break // the words after it belong to the script
		}
		if shell && encodedOption(w) {
			if i+1 < len(g.args) && depth < maxNesting {
				if text, ok := decodeCommand(g.args[i+1]); ok {
					return split(text, true, cwd, depth+1)
				}
			}
			g.uncertain = true
			return []segment{g}
		}
		switch {
		case base == "cmd" && (lw == "/c" || lw == "/k"),
			shell && commandOption(w),
			(base == "bash" || base == "sh" || base == "zsh") && w == "-c":
			inner = i + 1
		}
		if inner >= 0 {
			break
		}
	}
	if inner < 0 || inner >= len(g.args) || depth >= maxNesting {
		return []segment{g}
	}
	return split(strings.Join(g.args[inner:], " "), windows, cwd, depth+1)
}

// maxGlobProbes caps the paths that reachesGuard tries for one word: a word with more
// combinations of wildcard components is taken to reach scope guard.
const maxGlobProbes = 1 << 14

// guardNames are names of directories and files in the protected set of guard-runtime §10.1
// (anywhere, the client files, the system files and the Guard home's layout). A wildcard
// component of a word is tried with each name it matches, so that a glob such as
// ~/.secr*/policy.yaml is found to reach scope guard.
func guardNames() []string {
	return []string{
		".secruna", "secruna", "Secruna", "secruna.exe", ".claude", ".cursor", ".codex", ".config",
		"settings.json", "settings.local.json", "hooks.json", "cli.json", "cli-config.json", "config.toml",
		"Cellar", "node_modules", "@secruna", "plugins", "secruna-guard", "managed-settings.json",
		"managed-settings.d", "managed-mcp.json", "etc", "claude-code", "cursor", "codex", "Library",
		"Application Support", "ClaudeCode", "Cursor", "LaunchAgents", "com.secruna.sync.plist", "systemd",
		"user", "secruna-sync.service", "secruna-sync.timer", "policy.yaml", "exceptions.yaml",
		"config.yaml", "state", "control", "grants", "events", "compiled", "applied.json", "backups",
		"opt", "usr", "local", "bin", "lib", "homebrew", "ProgramData", "OpenAI", "Program Files",
	}
}

// guardMarkers are the texts that a word with an unbounded expansion ($NAME, ${…}, $(…), a
// backtick, ~user) must not hold: the expansion may be any path, and the rest of the word
// names Guard, a client configuration directory or variable, or a protected file.
func guardMarkers() []string {
	return []string{
		"secruna", ".claude", ".cursor", ".codex", "claude_config", "cursor_config", "codex_home",
		"settings.json", "settings.local.json", "hooks.json", "cli.json", "cli-config.json", "config.toml",
		"managed-settings", "managed-mcp", "launchagents", "policy.yaml", "exceptions.yaml", "config.yaml",
		"applied.json", "grants", "device.key",
	}
}

// substitute replaces in a POSIX word the expansions whose value the pass knows: $HOME and
// $PWD when the environment snapshot lacks them (the account's home directory and the
// tracked working directory), and the special parameters $?, $#, $$, $! and $-, whose values
// hold no "/".
func substitute(word, cwd string, paths action.PathContext) string {
	if !strings.Contains(word, "$") {
		return word
	}
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		if word[i] != '$' || i+1 == len(word) {
			b.WriteByte(word[i])
			continue
		}
		rest := word[i+1:]
		if strings.IndexByte("?#$!-", rest[0]) >= 0 {
			b.WriteByte('0')
			i++
			continue
		}
		var name string
		var used int
		if rest[0] == '{' {
			end := strings.IndexByte(rest, '}')
			if end < 0 {
				b.WriteByte('$')
				continue
			}
			name, used = rest[1:end], end+1
		} else {
			n := 0
			for n < len(rest) && identifier(rest[n:n+1]) {
				n++
			}
			name, used = rest[:n], n
		}
		value := ""
		switch {
		case name == "HOME" && paths.Env["HOME"] == "":
			value = paths.Home
		case name == "PWD" && paths.Env["PWD"] == "":
			value = cwd
		}
		if value == "" {
			b.WriteByte('$')
			continue
		}
		b.WriteString(value)
		i += used
	}
	return b.String()
}

// unbounded reports whether a POSIX word holds an expansion whose value the pass cannot bound:
// a variable or positional parameter, ${…}, $(…), $'…', a backtick, or ~user.
func unbounded(word string) bool {
	if strings.HasPrefix(word, "~") && len(word) > 1 && word[1] != '/' || strings.Contains(word, "`") {
		return true
	}
	for i := 0; i+1 < len(word); i++ {
		if word[i] == '$' && (identifier(word[i+1:i+2]) || strings.IndexByte("{('\"\\@*", word[i+1]) >= 0) {
			return true
		}
	}
	return false
}

// braceList reports whether a word holds a brace expansion {a,b} or {a..b}.
func braceList(word string) bool {
	for i := 0; i < len(word); i++ {
		if word[i] != '{' {
			continue
		}
		end := strings.IndexByte(word[i:], '}')
		if end < 0 {
			return false
		}
		if inner := word[i+1 : i+end]; strings.Contains(inner, ",") || strings.Contains(inner, "..") {
			return true
		}
	}
	return false
}

// dynamic reports whether a POSIX word is not a literal path: an expansion, a glob, a dollar
// sign or a brace list.
func dynamic(word string) bool {
	return unbounded(word) || strings.ContainsAny(word, "$*?[") || braceList(word)
}

// literalBraces reports whether a POSIX word holds braces that cannot form a brace list, which
// needs a "," or a "..": the shell passes them on as written ({print}, HEAD@{1}, {}).
func literalBraces(word string) bool {
	return strings.ContainsAny(word, "{}") && !strings.Contains(word, ",") && !strings.Contains(word, "..")
}

// bracesReachGuard reports whether a word of literalBraces, which action.NormalisePath refuses,
// may name a file of scope guard. find and xargs put any path in the place of {}, so a marker of
// guardMarkers counts as reaching it, and so does a word that resolveBraces cannot resolve.
func bracesReachGuard(word, cwd string, paths action.PathContext, scopes *action.Scopes) bool {
	lower := strings.ToLower(word)
	if slices.ContainsFunc(guardMarkers(), func(m string) bool { return strings.Contains(lower, m) }) {
		return true
	}
	p, ok := resolveBraces(word, cwd, paths)
	return !ok || scopes.InScope(p, action.ScopeGuard)
}

// resolveBraces is resolve and, for a word of literalBraces that it refuses, resolve again with
// a neutral character for each brace. ${NAME} resolves the first time.
func resolveBraces(word, cwd string, paths action.PathContext) (string, bool) {
	p, ok := resolve(word, cwd, paths)
	if !ok && literalBraces(word) {
		return resolve(strings.NewReplacer("{", "x", "}", "x").Replace(word), cwd, paths)
	}
	return p, ok
}

// reachesGuard reports whether a dynamic POSIX word may name a file of scope guard. A word
// with an unbounded expansion may when it holds a marker of guardMarkers. Otherwise every
// wildcard component (a glob, a brace list, a dollar sign) is replaced by each name of
// guardNames and of the home directory that it matches, and by a neutral name, below the
// resolved fixed directory before it; a later "." or ".." component, a brace list across a
// "/", a relative word without a working directory, an unresolvable fixed directory or too
// many combinations count as reaching it.
func reachesGuard(word, cwd string, paths action.PathContext, scopes *action.Scopes) bool {
	if unbounded(word) {
		lower := strings.ToLower(word)
		return slices.ContainsFunc(guardMarkers(), func(m string) bool { return strings.Contains(lower, m) })
	}
	comps := strings.Split(word, "/")
	if slices.ContainsFunc(comps, func(c string) bool { return strings.Count(c, "{") != strings.Count(c, "}") }) {
		return true
	}
	base := cwd
	switch {
	case comps[0] == "~":
		base, comps = paths.Home, comps[1:]
	case comps[0] == "":
		base, comps = "/", comps[1:]
	case cwd == "":
		return true
	}
	first := slices.IndexFunc(comps, wildcard)
	if first < 0 {
		return false
	}
	fixed, ok := resolve(strings.TrimSuffix(base, "/")+"/"+strings.Join(comps[:first], "/"), cwd, paths)
	if !ok {
		return true
	}
	fold := paths.OS != "linux"
	names := slices.Concat(guardNames(), strings.Split(paths.Home, "/"))
	var options [][]string
	total := 1
	for _, c := range comps[first:] {
		switch {
		case c == "":
			continue
		case c == "." || c == "..":
			return true
		case !wildcard(c):
			if fold {
				c = strings.ToLower(c)
			}
			options = append(options, []string{c})
			continue
		}
		pattern, brace := c, braceList(c)
		if brace {
			pattern = braceStar(c)
		}
		if pattern == "**" {
			pattern = "*"
		}
		if fold {
			pattern = strings.ToLower(pattern)
		}
		opts := []string{"x"}
		for _, n := range names {
			if n == "" || strings.HasPrefix(n, ".") && !strings.HasPrefix(pattern, ".") && !brace {
				continue
			}
			if fold {
				n = strings.ToLower(n)
			}
			if m, err := path.Match(pattern, n); m || err != nil {
				opts = append(opts, n)
			}
		}
		options = append(options, opts)
		if total *= len(opts); total > maxGlobProbes {
			return true
		}
	}
	idx := make([]int, len(options))
	for {
		parts := make([]string, len(options))
		for i := range options {
			parts[i] = options[i][idx[i]]
		}
		if scopes.InScope(strings.TrimSuffix(fixed, "/")+"/"+strings.Join(parts, "/"), action.ScopeGuard) {
			return true
		}
		i := len(idx) - 1
		for ; i >= 0; i-- {
			if idx[i]++; idx[i] < len(options[i]) {
				break
			}
			idx[i] = 0
		}
		if i < 0 {
			return false
		}
	}
}

// wildcard reports whether a path component holds a glob character, a dollar sign or a brace
// list.
func wildcard(c string) bool { return strings.ContainsAny(c, "$*?[") || braceList(c) }

// braceStar replaces each brace list of a component by "*".
func braceStar(c string) string {
	var b strings.Builder
	for {
		start := strings.IndexByte(c, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(c[start:], '}')
		if end < 0 {
			break
		}
		b.WriteString(c[:start] + "*")
		c = c[start+end+1:]
	}
	b.WriteString(c)
	return b.String()
}

// rawReachesGuard reads a POSIX command line with the pass's own split and reports whether a
// word the classifier may have dropped reaches scope guard: a redirection target in the scope,
// a dynamic word that may (see reachesGuard), or the value of an assignment NAME=value that
// names a file of the scope. After
// cd, pushd or popd the working directory of a later relative word is not known.
func rawReachesGuard(cmd, cwd string, paths action.PathContext, scopes *action.Scopes) bool {
	for _, g := range split(cmd, false, cwd, 0) {
		words := slices.Concat([]string{g.written}, g.args, g.redirs)
		if slices.ContainsFunc(words, func(w string) bool { return w == "cd" || w == "pushd" || w == "popd" }) {
			cwd = ""
		}
		for n, w := range words {
			w = substitute(w, cwd, paths)
			if n > len(g.args) { // a redirection target; only its path counts here
				if p, ok := resolveBraces(w, cwd, paths); ok && scopes.InScope(p, action.ScopeGuard) {
					return true
				}
			}
			if key, value, ok := strings.Cut(w, "="); ok && identifier(key) {
				if p, ok := resolveBraces(value, cwd, paths); ok && scopes.InScope(p, action.ScopeGuard) {
					return true
				}
				w = value
			}
			if w != "" && dynamic(w) && reachesGuard(w, cwd, paths, scopes) {
				return true
			}
		}
	}
	return false
}
