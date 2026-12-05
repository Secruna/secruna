// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"slices"
	"strings"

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
	Segment int    // index of the segment in the action, or in the pass's own split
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
}

// candidate is a word of a segment that may name a path, with its role.
type candidate struct {
	word, role string
	redirect   bool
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
	// The classifier drops a path it could not resolve (a redirection to $VAR/x among them),
	// so the pass cannot see that operand; it may lie in scope guard.
	if sh.Dialect == "posix" && a.PathsUnresolved {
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
	if sh.Dialect == "posix" {
		markUnguardedEnv(s)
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
		reader := entry != nil && entry.Reader
		for _, c := range candidates(g) {
			if c.word == "" {
				continue // an empty grep pattern is not a path
			}
			p, ok := resolve(c.word, g.cwd, paths)
			if !ok {
				markUnresolved()
				continue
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
				src := map[bool]string{true: "redirect", false: "arg"}[c.redirect]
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
	return out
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
// in PowerShell), a key=value value, every positional word, every redirection target, and the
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
				out = append(out, candidate{word: value, role: role})
			case (isDir(flag) || windows && strings.HasPrefix(w, "-")) && i+1 < len(g.args):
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
// introduce a redirection target. cmd /c, powershell -Command, bash -c and sh -c are unwrapped
// up to maxNesting levels.
func split(cmd string, windows bool, cwd string, depth int) []segment {
	var out []segment
	var cur segment
	var word strings.Builder
	inWord, redirect, dup := false, false, false
	var quote rune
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
			out = append(out, unwrap(cur, windows, cwd, depth)...)
		}
		cur, redirect, dup = segment{}, false, false
	}
	for _, r := range cmd {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			flush()
		case r == '&' && redirect && !inWord && !dup:
			dup = true // >&: a descriptor follows, or in a POSIX shell a file
		case r == ';' || r == '&' || r == '|' || r == '\n' || r == '(' || r == ')':
			end()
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
	return out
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
	inner := -1
	for i, w := range g.args {
		lw := strings.ToLower(w)
		switch {
		case base == "cmd" && (lw == "/c" || lw == "/k"),
			(base == "powershell" || base == "pwsh") && (lw == "-command" || lw == "-c"),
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
