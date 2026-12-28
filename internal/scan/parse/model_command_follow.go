// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// The limits of following a referenced script (scan-engine §3.2): the
// first MaxFollowLines lines of a script of at most MaxFollowBytes.
const (
	MaxFollowLines = 200
	MaxFollowBytes = 512 << 10
	// MaxFollowScripts is the number of distinct scripts followed per unit;
	// a further script is recorded unparsed. Not in §3.2.
	MaxFollowScripts = 64
	// MaxFollowNodes is the number of followed_script nodes per unit, since
	// one line can hold many commands. The script that crosses it keeps the
	// nodes below it and is recorded unparsed. Not in §3.2.
	MaxFollowNodes = MaxFollowScripts * MaxFollowLines
)

// reasonUnresolvedPath is the Unknown reason of runs_tracked_script when the
// script path holds an expansion that the producer does not resolve, or a
// wrapper hides the path or its directory.
const reasonUnresolvedPath = "script_path_unresolved"

// scriptInterpreters are the interpreters producer rule 2 skips before the
// program token (scan-engine §3.4).
var scriptInterpreters = []string{"sh", "bash", "node", "python", "python3", "deno", "bun"} //nolint:gochecknoglobals // immutable data list

// rootDirs are the expansions that name the unit root in hook, workflow and
// MCP commands and directories; a path below one is resolved from the root.
var rootDirs = []string{ //nolint:gochecknoglobals // immutable data list
	"$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}", "$CURSOR_PROJECT_DIR", "${CURSOR_PROJECT_DIR}",
	"$GITHUB_WORKSPACE", "${GITHUB_WORKSPACE}", "${{ github.workspace }}", "${{github.workspace}}",
	"${workspaceFolder}", "${workspaceRoot}",
}

// programToken returns the program token of producer rule 2: the first
// argument that is not an option, or the value of one, after a skipped
// interpreter (none when an option makes it run inline code or standard
// input), the file that source or . reads, else the program itself when it is
// a path. "" means the command runs no script file.
func programToken(seg classify.Segment) string {
	if seg.Program == "source" || seg.Program == "." {
		return sourcedFile(seg.Args)
	}
	base := programBase(seg.Program)
	if !slices.Contains(scriptInterpreters, base) {
		if strings.Contains(seg.Program, "/") {
			return seg.Program
		}
		return ""
	}
	shell := base == "sh" || base == "bash"
	for i := 0; i < len(seg.Args); i++ {
		a := seg.Args[i]
		switch {
		case a == "--" || a == "-" && shell:
			return firstWord(seg.Args[i+1:])
		case a == "-":
			return "" // the program is read from standard input
		case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") && shell:
			inline, values := interpreterOption(base, a)
			if inline {
				return ""
			}
			i += values
		case base == "deno" && a == "eval":
			return ""
		case a == "run" && (base == "deno" || base == "bun") && !slices.Contains(seg.Args[:i], "run"):
		default:
			return a
		}
	}
	return ""
}

// unwrapped returns the first segment of command, parsed as seg, without the
// wrappers that pkg/classify removes (env, sudo, nohup and the like).
// movesDir is true when a wrapper changes the directory that a relative path
// resolves from. ok is false when a wrapper hides what it starts; a command
// that parses but does not unwrap is taken as written when that names a
// script.
func unwrapped(command string, seg classify.Segment) (_ classify.Segment, movesDir, ok bool) {
	effective, err := classify.Unwrap(command)
	if err != nil || len(effective) == 0 {
		return seg, false, programToken(seg) != ""
	}
	e := effective[0]
	if e.Form == classify.FormAlone && slices.Contains(e.Tags, classify.TagIndirection) {
		return seg, false, false
	}
	if len(e.Wrappers) == 0 {
		return seg, false, true
	}
	return classify.Segment{Program: e.Word, Args: e.Args}, wrapperMovesDir(e), true
}

// wrapperMovesDir reports whether an option of a removed env or sudo changes
// the directory: -C and --chdir of env, -D, -R, -i and their long forms of
// sudo. It reads the words before the program, or all words when env -S has
// rewritten them; a value that looks like such an option counts as one.
func wrapperMovesDir(e classify.Effective) bool {
	env, sudo := slices.Contains(e.Wrappers, "env"), slices.Contains(e.Wrappers, "sudo")
	words := e.Source.Args
	if n := len(words) - len(e.Args) - 1; n >= 0 && words[n] == e.Word && slices.Equal(words[n+1:], e.Args) {
		words = words[:n]
	} else {
		words = strings.Fields(strings.Join(words, " "))
	}
	return slices.ContainsFunc(words, func(w string) bool {
		switch {
		case strings.HasPrefix(w, "--"):
			return (env || sudo) && strings.HasPrefix(w, "--ch") || sudo && w == "--login"
		case strings.HasPrefix(w, "-"):
			return env && strings.Contains(w, "C") || sudo && strings.ContainsAny(w, "DRi")
		}
		return false
	})
}

// sourcedFile is the file operand of source or .; an option other than --
// gives none, since it can change where the file is looked up.
func sourcedFile(args []string) string {
	first := firstWord(args)
	switch {
	case first == "--":
		return firstWord(args[1:])
	case strings.HasPrefix(first, "-"):
		return ""
	}
	return first
}

// firstWord is the first of words, "" when there is none.
func firstWord(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// interpreterOption reads one option word of an interpreter: inline is true
// when the interpreter then runs code, a module or standard input instead of
// a file, and values is the number of following words the option takes. An
// option that is not listed takes none.
func interpreterOption(base, arg string) (inline bool, values int) {
	name, _, attached := strings.Cut(arg, "=")
	takes := func(names ...string) int {
		if !attached && slices.Contains(names, name) {
			return 1
		}
		return 0
	}
	switch base {
	case "sh", "bash":
		if strings.HasPrefix(arg, "--") {
			return false, takes("--rcfile", "--init-file")
		}
		// Short options may be grouped, e.g. -ec or -euo pipefail; each o and
		// O takes a word.
		return arg[0] == '-' && strings.ContainsAny(arg, "cs"), strings.Count(arg, "o") + strings.Count(arg, "O")
	case "python", "python3":
		if strings.HasPrefix(arg, "--") {
			return false, takes("--check-hash-based-pycs")
		}
		// Short options may be grouped, e.g. -uc; W and X take the rest of
		// the word or the next one.
		if i := strings.IndexAny(arg, "cmWX"); i > 0 {
			if arg[i] == 'c' || arg[i] == 'm' {
				return true, 0
			}
			if i == len(arg)-1 {
				return false, 1
			}
		}
		return false, 0
	case "deno":
		return false, takes("-c", "--config", "--import-map", "--cert", "--location", "--seed", "--ext", "-L",
			"--log-level", "--preload")
	}
	// node and bun.
	if slices.Contains([]string{"-e", "-p", "-pe", "--eval", "--print"}, name) {
		return true, 0
	}
	values = takes("-r", "--require", "--import", "--env-file")
	if base == "bun" {
		return false, values + takes("--preload", "-d", "--define", "-l", "--loader", "--tsconfig-override")
	}
	return false, values + takes("--loader", "--experimental-loader", "-C", "--conditions", "--env-file-if-exists",
		"--input-type", "--title", "--disable-warning", "--unhandled-rejections", "--dns-result-order",
		"--icu-data-dir", "--openssl-config", "--redirect-warnings", "--watch-path")
}

// runsTrackedScript applies producer rule 2 to a command: it returns
// runs_tracked_script and the unit-relative script path ("" when the command
// runs no script inside the unit root). The path resolves from s.dir; an
// absolute or home path, or one that leaves the root, is outside (false).
// Unknown when the command does not parse, a wrapper hides what it starts or
// changes the directory, the path or the directory it resolves from holds an
// unresolved expansion, or the index is unknown (no index, a user unit, an
// index that cannot answer).
func runsTrackedScript(u UnitInput, s cmdSource) (model.Value, string) {
	l := model.Loc{Line: s.line}
	no := model.NewBool(false, l)
	parsed, err := classify.Parse(s.text)
	if err != nil {
		return model.NewUnknown(reasonUnparsed, l), ""
	}
	if len(parsed.Segments) == 0 {
		return no, ""
	}
	seg, movesDir, ok := unwrapped(s.text, parsed.Segments[0])
	if !ok {
		return model.NewUnknown(reasonUnresolvedPath, l), ""
	}
	tok, dir := programToken(seg), s.dir
	if tok == "" {
		return no, ""
	}
	if movesDir {
		dir = unknownDir
	}
	for _, root := range rootDirs {
		if rest, ok := strings.CutPrefix(tok, root+"/"); ok {
			tok, dir = rest, ""
			break
		}
	}
	switch {
	case strings.ContainsAny(tok, "$`"):
		return model.NewUnknown(reasonUnresolvedPath, l), ""
	case path.IsAbs(tok) || strings.HasPrefix(tok, "~") || strings.Contains(tok, `\`):
		return no, ""
	case dir == unknownDir:
		return model.NewUnknown(reasonUnresolvedPath, l), ""
	}
	p := path.Join(dir, tok)
	if p == "." || p == ".." || path.IsAbs(p) || strings.HasPrefix(p, "../") {
		return no, ""
	}
	for _, f := range u.Files {
		if f.Path == p && f.Symlink == "outside" {
			return no, ""
		}
	}
	if u.Kind != "repository" || u.Tracked == nil {
		return model.NewUnknown(reasonGitIndex, l), p
	}
	switch u.Tracked(p) {
	case gitindex.TrackedTrue:
		return model.NewBool(true, l), p
	case gitindex.TrackedFalse:
		return no, p
	case gitindex.TrackedUnknown:
	}
	return model.NewUnknown(reasonGitIndex, l), p
}

// follow emits the followed_script nodes of the first MaxFollowLines lines
// of script, a tracked file of the unit that inv runs, each linked to inv by
// invoked_by. The script is read, never executed, and not followed further.
// A script that cannot be read or is larger than MaxFollowBytes yields no
// node and an Unparsed record naming command. A script is followed once per
// unit, linked to its first invoker; later invokers name it by script_path.
// Past MaxFollowScripts distinct scripts, or when the parse budget has ended,
// a script is not read and is recorded unparsed. The script whose nodes would
// pass MaxFollowNodes is cut there and recorded unparsed.
func (p *commandProducer) follow(inv model.Node, s cmdSource, script string) {
	if p.followed[script] {
		return
	}
	p.followed[script] = true
	if p.in.ReadFile == nil || len(p.followed) > MaxFollowScripts {
		p.unparsed(script)
		return
	}
	if p.ctx.Err() != nil {
		p.out.Diagnostics = append(p.out.Diagnostics, lineTimeout(Location{Unit: p.u.ID, Path: script}))
		p.unparsed(script)
		return
	}
	data, err := p.in.ReadFile(script, MaxFollowBytes)
	if err != nil || len(data) > MaxFollowBytes {
		p.unparsed(script)
		return
	}
	doc, diags := p.followedCommands(s, script, normalizeEOL(strings.TrimPrefix(string(data), "\ufeff")))
	p.out.Diagnostics = append(p.out.Diagnostics, diags...)
	if doc == nil {
		p.unparsed(script)
		return
	}
	if room := MaxFollowNodes - p.followedNodes; len(doc.Commands) > room {
		doc.Commands = doc.Commands[:room]
		p.unparsed(script)
	}
	p.followedNodes += len(doc.Commands)
	none := model.Loc{}
	by := model.NewMap([]model.Member{
		{Key: "file", Value: model.NewString(inv.File, "", none)},
		{Key: "source_kind", Value: str(s.kind)},
		{Key: "source_ref", Value: model.NewString(s.ref, "", none)},
		{Key: "line", Value: model.NewInt(int64(s.line), none)},
		{Key: "column", Value: model.NewInt(int64(s.column), none)},
	}, none)
	common := model.Node{
		Kind: KindCommand, Unit: p.u.ID, File: script, Scope: inv.Scope, Client: inv.Client,
		GitTracked: model.NewBool(true, none),
	}
	p.emitShell(common, doc, cmdFollowed, s.dir, by)
}

// followedCommands returns the commands that start on the first
// MaxFollowLines lines of the script that s runs. A statement that goes on
// past them is kept whole. A script that no shell reads is not parsed as
// shell: its lines are fallback commands.
func (p *commandProducer) followedCommands(s cmdSource, script, text string) (*ShellDoc, []Diagnostic) {
	in, first := Input{Unit: p.u.ID, Path: script}, firstLines(text, MaxFollowLines)
	if isPS1(script) {
		in.Data = []byte(first)
		return powerShell(p.ctx, in)
	}
	sc := NewScript(first, 1, true)
	sc.raw = !shellReads(s.text, text)
	doc, diags := ShellScripts(p.ctx, in, []Script{sc})
	split := doc != nil && (doc.Fallback || endsEscaped(strings.TrimSuffix(first, "\n"), false))
	if sc.raw || len(first) == len(text) || !split {
		return doc, diags
	}
	// The cut may have split a statement: read the script whole. When it does
	// not parse either, the cut text is what is known.
	whole, more := ShellScripts(p.ctx, in, []Script{NewScript(text, 1, true)})
	if whole == nil {
		return nil, more
	}
	if whole.Fallback {
		return doc, diags
	}
	whole.Commands = slices.DeleteFunc(whole.Commands, func(c ShellCommand) bool { return c.Line > MaxFollowLines })
	return whole, slices.DeleteFunc(more, func(d Diagnostic) bool { return d.Line > MaxFollowLines })
}

// shellReads reports whether a shell reads the script text that command
// runs: the interpreter that the command names, behind the wrappers that
// unwrapped removes, decides, else the shebang. The kernel leaves a script
// without a shebang to the shell.
func shellReads(command, text string) bool {
	shells := []string{"sh", "bash", "zsh", "dash", "ksh", "source", "."}
	if parsed, err := classify.Parse(command); err == nil && len(parsed.Segments) > 0 {
		seg, _, _ := unwrapped(command, parsed.Segments[0])
		base := programBase(seg.Program)
		if slices.Contains(shells, base) {
			return true
		}
		if slices.Contains(scriptInterpreters, base) {
			return false
		}
	}
	first, _, _ := strings.Cut(text, "\n")
	line, ok := strings.CutPrefix(first, "#!")
	return !ok || slices.Contains(shells, runProgram(strings.Fields(line)))
}

// firstLines returns the first n lines of text.
func firstLines(text string, n int) string {
	end := 0
	for i := 0; i < n; i++ {
		j := strings.IndexByte(text[end:], '\n')
		if j < 0 {
			return text
		}
		end += j + 1
	}
	return text[:end]
}
