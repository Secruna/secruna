// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// Fact is a command shape that the dangerous-command patterns of
// scan-rules-catalogue §2.4 are built from.
type Fact string

// Facts of a segment.
const (
	// FactDownloadIntoInterpreter: a downloader (curl, wget, iwr,
	// Invoke-WebRequest, http/https, xh/xhs, aria2c) in an earlier pipeline
	// stage or a script process substitution feeds this shell or interpreter
	// (download_exec). A segment of a shell body reads the input of its shell
	// unless an inner pipeline feeds it. Also a segment whose code begins a line
	// with a substitution of a downloader (sh -c "$(curl …)"), powershell -Command
	// whose iex runs one, and a shell whose literal here-document or here-string
	// holds a segment with this fact.
	FactDownloadIntoInterpreter Fact = "download_into_interpreter"
	// FactDecodeExec: a decoder (base64 or base32 -d, uudecode, xxd -r,
	// openssl enc -d or a cipher command with -d) in an earlier stage or a
	// script process substitution feeds this shell or interpreter, or the
	// segment is PowerShell -EncodedCommand (decode_exec). Code substitutions and
	// literal shell input count as for FactDownloadIntoInterpreter.
	FactDecodeExec Fact = "decode_and_execute"
	// FactInlineInterpreter: the segment runs inline code: sh -c, eval, or an
	// interpreter with inline code such as python -c (inline_interpreter).
	FactInlineInterpreter Fact = "inline_interpreter"
)

// CommandFacts are the facts of a command line, one entry per effective
// segment.
type CommandFacts struct {
	// Segments are the effective segments in source order; the inner
	// segments of a shell body or eval words follow their segment.
	Segments []SegmentFacts
}

// SegmentFacts are the facts of one effective segment (Unwrap).
type SegmentFacts struct {
	Program  string   // effective program, base name
	Args     []string // words after the effective program; nil when none
	Wrappers []string // removed wrappers, outermost first
	// Flags are the words of Args that start with '-', up to "--", with the
	// value of --name=value removed; sorted and unique. For netcat (nc, ncat
	// and netcat, also as .exe), known short option clusters also expose their
	// individual flags; option values are not split. Other programs retain
	// their option words: a consumer that looks for a short flag must also
	// look inside clusters.
	Flags  []string
	Redirs []Redir
	Depth  int
	// Pipeline numbers the pipeline the segment is a stage of, from 1 and
	// unique within the command; 0 when the segment is in no pipeline.
	// Segments inside a compound stage, ( … ) | sh, share its stage.
	Pipeline int
	Stage    int // 0-based stage within Pipeline
	// InlineCode is the code of an interpreter with inline code, the body of
	// sh -c or watch, or the joined eval words.
	InlineCode string
	Facts      []Fact // sorted and unique
}

// Has reports whether any segment has fact f.
func (c CommandFacts) Has(f Fact) bool {
	for _, s := range c.Segments {
		if slices.Contains(s.Facts, f) {
			return true
		}
	}
	return false
}

// Internal inconsistencies, reported rather than guessed around.
var (
	errAlignment = errors.New("classify: pipeline positions do not align with the segments")
	errBody      = errors.New("classify: the body of a nested command was not found")
)

// Facts unwraps command and returns the facts of every effective segment. It
// never executes anything. On any error the result has no segments: a
// *SyntaxError when the command, a nested body or the literal input of a shell
// does not parse, a *LimitError when a limit is exceeded. An error means the command was not
// assessed; the caller lowers its confidence (scan-engine §3.1 rule 5) and
// must not read the empty result as a command without dangerous facts.
func Facts(command string) (CommandFacts, error) {
	effs, err := Unwrap(command)
	if err != nil {
		return CommandFacts{}, err
	}
	b := factsBuilder{}
	if err := b.level(command, effs); err != nil {
		return CommandFacts{}, err
	}
	return CommandFacts{Segments: b.out}, nil
}

type factsBuilder struct {
	out   []SegmentFacts
	pipes int // pipelines numbered so far, over all levels
	// bodies are the facts of the here-documents and here-strings read so far:
	// the segments of a group share one, which is read once.
	bodies map[bodyKey][]Fact
}

// bodyKey is the text of a here-document or here-string that a segment at
// depth runs.
type bodyKey struct {
	depth int
	text  string
}

// level adds the facts of effs, the effective segments of command, and of
// their inner bodies.
func (b *factsBuilder) level(command string, effs []Effective) error {
	return b.levelAt(command, effs, 0, nil)
}

// levelAt is level at nesting depth; stdin are the facts of what feeds the
// standard input of command, which a segment outside a pipeline and the
// first stage of a pipeline inherit: curl x | bash -c sh.
func (b *factsBuilder) levelAt(command string, effs []Effective, depth int, stdin []Fact) error {
	pos, err := b.positions(command, depth)
	if err != nil {
		return err
	}
	if len(pos) != len(effs) {
		return errAlignment
	}
	segs := make([]SegmentFacts, len(effs))
	for i, e := range effs {
		if !sameSource(pos[i].source, e.Source) {
			return errAlignment
		}
		if isPowerShell(e.Program) && !isLocalPath(e.Word) {
			e = powerShellFacts(e)
			effs[i] = e
		}
		args := e.Args
		if len(args) == 0 {
			args = nil
		}
		segs[i] = SegmentFacts{
			Program: e.Program, Args: args, Wrappers: e.Wrappers, Flags: commandFlags(e),
			Redirs: e.Source.Redirs, Depth: e.Depth, Pipeline: pos[i].pipe, Stage: pos[i].stage,
		}
	}
	feeds := make([][]Fact, len(effs))
	for i, e := range effs {
		var facts []Fact
		if segs[i].Pipeline == 0 || segs[i].Stage == 0 {
			feeds[i] = slices.Clone(stdin)
		}
		for j := range effs {
			if segs[i].Pipeline == 0 || segs[j].Pipeline != segs[i].Pipeline || segs[j].Stage >= segs[i].Stage {
				continue
			}
			if isDownloader(effs[j].Program) {
				feeds[i] = append(feeds[i], FactDownloadIntoInterpreter)
			}
			if isDecoder(effs[j]) {
				feeds[i] = append(feeds[i], FactDecodeExec)
			}
		}
		if readsCodeFromStdin(e) {
			facts = append(facts, feeds[i]...)
		}
		if isInline(e) {
			facts = append(facts, FactInlineInterpreter)
		}
		if e.Form == FormInline && e.Inline.Option == "-EncodedCommand" && isPowerShell(e.Program) {
			facts = append(facts, FactDecodeExec)
		}
		facts = append(facts, substitutionFacts(e, effs)...)
		if e.Form == FormInline && e.Inline.Option == "-Command" && isPowerShell(e.Program) && powerShellDownload(e.Inline.Code) {
			facts = append(facts, FactDownloadIntoInterpreter)
		}
		body, err := b.bodyFacts(e)
		if err != nil {
			return err
		}
		facts = append(facts, body...)
		slices.Sort(facts)
		segs[i].Facts = slices.Compact(facts)
	}
	for i, e := range effs {
		segs[i].InlineCode = e.body // also of a body that is not literal, which has no Inner
		if e.Inline != nil {
			segs[i].InlineCode = e.Inline.Code
		}
		b.out = append(b.out, segs[i])
		if len(e.Inner) == 0 {
			continue
		}
		body, ok := bodyOf(e)
		if !ok {
			return errBody
		}
		if err := b.levelAt(body, e.Inner, e.Depth+1, feeds[i]); err != nil {
			return err
		}
	}
	return nil
}

// sameSource checks identity as well as count before assigning pipeline facts.
func sameSource(a, b Segment) bool {
	return a.Program == b.Program && a.Depth == b.Depth && slices.Equal(a.Args, b.Args) &&
		slices.Equal(a.Assigns, b.Assigns) && slices.Equal(a.Redirs, b.Redirs)
}

func readsCodeFromStdin(e Effective) bool {
	if e.Form == FormShellStdin || e.Form == FormStdin {
		return true
	}
	if isLocalPath(e.Word) {
		return false
	}
	if e.Form == FormSource { // . /dev/stdin runs the input in the current shell
		return len(e.Args) > 0 && isStdinPath(e.Args[0])
	}
	if isShell(e.Program) && e.Form == FormShellFile {
		form, _ := shellForm(e.Args)
		return form == FormShellStdin
	}
	return len(e.Args) == 0 && isInvokeExpression(e.Program)
}

func isInvokeExpression(p string) bool {
	return strings.EqualFold(p, "iex") || strings.EqualFold(p, "Invoke-Expression")
}

// bodyFacts returns the download and decode facts of the literal here-document
// or here-string that e runs as its commands (stdinBody). Its commands are no
// segments, as in Parse, so e carries their facts. Like the body of sh -c, a
// text that does not parse or exceeds a limit is an error.
func (b *factsBuilder) bodyFacts(e Effective) ([]Fact, error) {
	if !readsCodeFromStdin(e) {
		return nil, nil
	}
	text := stdinBody(e.Source.Redirs)
	switch {
	case text == "":
		return nil, nil
	case isPowerShell(e.Program):
		if powerShellDownload(text) {
			return []Fact{FactDownloadIntoInterpreter}, nil
		}
		return nil, nil
	case !isShell(e.Program) && e.Form != FormSource:
		return nil, nil
	}
	key := bodyKey{e.Depth, text}
	if facts, ok := b.bodies[key]; ok {
		return facts, nil
	}
	if b.bodies == nil {
		b.bodies = map[bodyKey][]Fact{}
	}
	u := unwrapper{}
	effs, _, err := u.tree(text, e.Depth+1)
	if err != nil {
		return nil, err
	}
	inner := factsBuilder{bodies: b.bodies}
	if err := inner.levelAt(text, effs, e.Depth+1, nil); err != nil {
		return nil, err
	}
	var facts []Fact
	for _, f := range []Fact{FactDecodeExec, FactDownloadIntoInterpreter} {
		if (CommandFacts{Segments: inner.out}).Has(f) {
			facts = append(facts, f)
		}
	}
	b.bodies[key] = facts
	return facts, nil
}

// powerShellDownload reports that Invoke-Expression runs the output of a
// downloader in the PowerShell text code: iex (iwr …), iex "$(iwr …)", or iex
// without an argument in a piece after the downloader (iwr … | iex). The
// pieces do not say which separator was between them, so iwr …; iex counts too.
func powerShellDownload(code string) bool {
	pieces, _ := splitPieces(code, false)
	fetched := false
	for _, p := range pieces {
		if len(p.words) == 0 {
			continue
		}
		first, operands := p.words[0], p.words[1:]
		name, attached, ok := strings.Cut(first.text, "(")
		if ok && isInvokeExpression(name) { // iex(iwr …)
			operands = append([]dialectWord{{text: "(" + attached, dynamic: true}}, operands...)
		}
		switch {
		case !isInvokeExpression(name):
			fetched = fetched || isDownloader(strings.TrimLeft(first.text, "($"))
			continue
		case len(operands) > 1 && strings.EqualFold(operands[0].text, "-Command"):
			operands = operands[1:]
		}
		if len(operands) == 0 && fetched || isDownloader(subexpressionProgram(operands)) {
			return true
		}
	}
	return false
}

// subexpressionProgram returns the first word inside the parenthesis or
// subexpression that words begins with, empty when it begins with neither. In
// a quoted word only $(…) outside '…' is one.
func subexpressionProgram(words []dialectWord) string {
	if len(words) == 0 || !words[0].dynamic || !strings.HasPrefix(words[0].text, "$(") &&
		(words[0].quoted || !strings.HasPrefix(words[0].text, "(")) {
		return ""
	}
	for _, w := range words {
		if inside := strings.Fields(strings.TrimLeft(w.text, "($")); len(inside) > 0 {
			return strings.TrimRight(inside[0], ")")
		}
	}
	return ""
}

func isInline(e Effective) bool {
	return e.Form == FormInline || e.Form == FormEval || (e.Form == FormShellCommand && isShell(e.Program))
}

func isPowerShell(p string) bool {
	p = strings.TrimSuffix(strings.ToLower(p), ".exe")
	return p == "pwsh" || p == "powershell"
}

// What a PowerShell option does with the word after it.
const (
	psNone    = iota // not a known option
	psFlag           // takes no value
	psValue          // the next word is its value
	psCommand        // the next word is code
	psEncoded        // the next word is encoded code
	psFile           // the next word is a script
)

// powerShellOption returns what the option w does. PowerShell accepts every
// prefix of an option name from a shortest one on (-exec, -NoP), after -, --
// or /, in any case.
func powerShellOption(w string) int {
	name, ok := strings.CutPrefix(w, "--")
	if !ok && w != "" && (w[0] == '-' || w[0] == '/') {
		name, ok = w[1:], true
	}
	if !ok || name == "" {
		return psNone
	}
	name = strings.ToLower(name)
	for _, o := range []struct {
		shortest, name string
		kind           int
	}{
		{"e", "encodedcommand", psEncoded},
		{"ec", "ec", psEncoded},
		{"c", "command", psCommand},
		{"commandw", "commandwithargs", psCommand},
		{"cwa", "cwa", psCommand},
		{"f", "file", psFile},
		{"ex", "executionpolicy", psValue},
		{"ep", "ep", psValue},
		{"encodeda", "encodedarguments", psValue},
		{"ea", "ea", psValue},
		{"inp", "inputformat", psValue},
		{"if", "if", psValue},
		{"o", "outputformat", psValue},
		{"of", "of", psValue},
		{"w", "windowstyle", psValue},
		{"wo", "workingdirectory", psValue},
		{"wd", "wd", psValue},
		{"config", "configurationname", psValue},
		{"configurationf", "configurationfile", psValue},
		{"cus", "custompipename", psValue},
		{"settings", "settingsfile", psValue},
		{"psc", "psconsolefile", psValue},
		{"v", "version", psValue},
		{"nop", "noprofile", psFlag},
		{"nol", "nologo", psFlag},
		{"noe", "noexit", psFlag},
		{"noni", "noninteractive", psFlag},
		{"i", "interactive", psFlag},
		{"l", "login", psFlag},
		{"sta", "sta", psFlag},
		{"mta", "mta", psFlag},
	} {
		if strings.HasPrefix(name, o.shortest) && strings.HasPrefix(o.name, name) {
			return o.kind
		}
	}
	return psNone
}

// powerShellFacts reads CLI options without the POSIX attached-short-option
// rule (which would read -ExecutionPolicy as -e plus code). Keep the original
// program and arguments for callers; this only adjusts the Scan facts.
func powerShellFacts(e Effective) Effective {
	e.Form, e.Inline = FormPlain, nil
	for i := 0; i < len(e.Args); i++ {
		next := ""
		if i+1 < len(e.Args) {
			next = e.Args[i+1]
		}
		kind := powerShellOption(e.Args[i])
		switch {
		case e.Args[i] == "-" || (next == "-" && (kind == psCommand || kind == psFile)):
			e.Form = FormStdin // - reads the script from standard input
			return e
		case kind == psCommand || kind == psEncoded:
			if next == "" {
				return e
			}
			option := "-Command"
			if kind == psEncoded {
				option = "-EncodedCommand"
			}
			e.Form, e.Inline = FormInline, &Inline{Option: option, Code: next}
			return e
		case kind == psFile || (kind == psNone && !strings.HasPrefix(e.Args[i], "-")):
			e.Form = FormFile
			return e
		case kind == psValue:
			i++ // option value, never inline code or another option
			if i == len(e.Args) {
				return e
			}
		case kind == psNone:
			return e // unrecognised syntax is not a known execution shape
		}
	}
	e.Form = FormStdin
	return e
}

func isDownloader(p string) bool {
	p = strings.TrimSuffix(strings.ToLower(p), ".exe")
	return slices.Contains([]string{"curl", "wget", "iwr", "invoke-webrequest", "http", "https", "xh", "xhs", "aria2c"}, p)
}

// substitutionFacts connects a script operand <(...) or a substitution that is
// code to its immediate producer segments. Original word nodes distinguish
// substitutions from quoted text, option values, concatenated paths and later
// script arguments.
func substitutionFacts(e Effective, effs []Effective) []Fact {
	from := codeSubstitutions(e)
	if ps := scriptSubstitution(e); ps != nil {
		from = append(from, ps)
	}
	if len(from) == 0 {
		return nil
	}
	var out []Fact
	for _, producer := range effs {
		if producer.Depth != e.Depth+1 || len(producer.words) == 0 {
			continue
		}
		at := producer.words[0].Pos().Offset()
		if !slices.ContainsFunc(from, func(n syntax.Node) bool { return at >= n.Pos().Offset() && at < n.End().Offset() }) {
			continue
		}
		if isDownloader(producer.Program) {
			out = append(out, FactDownloadIntoInterpreter)
		}
		if isDecoder(producer) {
			out = append(out, FactDecodeExec)
		}
	}
	return out
}

// codeSubstitutions returns the command substitutions whose output is a
// command of the code argument of e: those at the start of a line of it, as
// in sh -c "$(curl …)", but not sh -c "echo $(curl …)".
func codeSubstitutions(e Effective) []syntax.Node {
	word, option := codeWord(e)
	if word == nil {
		return nil
	}
	var out []syntax.Node
	start := true // only blanks on the line so far
	text := func(s string) {
		s, option = strings.TrimPrefix(s, option), ""
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			s, start = s[i+1:], true
		}
		start = start && strings.TrimSpace(s) == ""
	}
	var walk func([]syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				text(p.Value)
			case *syntax.SglQuoted:
				text(p.Value)
			case *syntax.DblQuoted:
				walk(p.Parts)
			case *syntax.CmdSubst:
				if start {
					out = append(out, p)
				}
				start = false
			default:
				start = false
			}
		}
	}
	walk(word.Parts)
	return out
}

// codeWord returns the original word that holds the start of the code argument
// of e, with the option that is attached to it (-c"…", --eval=…); nil when e
// has none or its words were rewritten (env -S).
func codeWord(e Effective) (word *syntax.Word, option string) {
	if isLocalPath(e.Word) || len(e.Args) == 0 || !e.everyWord(e.Args, 0, 0, nil) {
		return nil, ""
	}
	code := e.body
	switch {
	case e.Form == FormEval:
		return e.word(e.Args, 0), ""
	case isInvokeExpression(e.Program):
		if len(e.Args) > 1 && strings.EqualFold(e.Args[0], "-Command") {
			return e.word(e.Args, 1), ""
		}
		return e.word(e.Args, 0), ""
	case e.Form == FormInline:
		code = e.Inline.Code
	case e.Form != FormShellCommand || !isShell(e.Program):
		return nil, ""
	}
	if code == "" {
		return nil, ""
	}
	for i, a := range e.Args {
		if before, ok := strings.CutSuffix(a, code); ok {
			return e.word(e.Args, i), before
		}
	}
	return nil, ""
}

func scriptSubstitution(e Effective) *syntax.ProcSubst {
	if isLocalPath(e.Word) || (e.Form != FormShellFile && e.Form != FormFile) {
		return nil
	}
	shell := isShell(e.Program)
	spec, interpreter := interpreterFor(e.Program)
	if !shell && !interpreter {
		return nil
	}
	// Unwrap can rewrite arguments (env -S); only unchanged suffixes have
	// original word nodes whose positions can be compared with the producers.
	off := len(e.Source.Args) - len(e.Args)
	if off < 0 || len(e.words) != len(e.Source.Args)+1 || !slices.Equal(e.Source.Args[off:], e.Args) {
		return nil
	}
	i := 0
options:
	for ; i < len(e.Args); i++ {
		a := e.Args[i]
		switch {
		case a == "--" || a == "-":
			i++
			break options
		case shell && slices.Contains([]string{"--rcfile", "--init-file", "--emulate"}, a):
			i++
		case !shell && spec.takesNext(a):
			i++
		case shell && len(a) > 1 && (a[0] == '-' || a[0] == '+') && a[1] != '-':
			i += strings.Count(a[1:], "o") + strings.Count(a[1:], "O")
		case strings.HasPrefix(a, "-"):
		default:
			break options
		}
	}
	if i >= len(e.Args) {
		return nil
	}
	w := e.word(e.Args, i)
	if len(w.Parts) == 1 {
		if ps, ok := w.Parts[0].(*syntax.ProcSubst); ok && ps.Op == syntax.CmdIn {
			return ps
		}
	}
	return nil
}

// isDecoder recognises decoder options, including short clusters and GNU
// decode abbreviations. OpenSSL supports enc, base64 and common cipher aliases.
func isDecoder(e Effective) bool {
	flags := flagsOf(e.Args)
	short := func(c string) bool {
		return slices.ContainsFunc(flags, func(f string) bool { return f[1] != '-' && strings.ContainsAny(f[1:], c) })
	}
	switch e.Program {
	case "uudecode": // decodes with any options
		return true
	case "base64", "base32":
		return slices.ContainsFunc(flags, func(f string) bool {
			return len(f) >= 3 && strings.HasPrefix("--decode", f)
		}) || short("dD")
	case "xxd":
		return short("r")
	case "openssl":
		return len(e.Args) > 0 && (e.Args[0] == "enc" || e.Args[0] == "base64" || cipherAlias(e.Args[0])) && slices.Contains(flags, "-d")
	}
	return false
}

// cipherAlias reports a cipher command of openssl: a cipher family followed
// by key sizes, variants and modes only (aes-256-cbc, des-ede3-cbc, rc4).
func cipherAlias(cmd string) bool {
	family, rest, more := strings.Cut(cmd, "-")
	switch family {
	case "aes", "aria", "camellia":
		if !more { // the family alone is no command
			return false
		}
	case "aes128", "aes192", "aes256", "aria128", "aria192", "aria256", "camellia128", "camellia192", "camellia256",
		"bf", "blowfish", "cast", "cast5", "chacha20", "des", "des3", "desx", "idea", "rc2", "rc4", "rc5", "seed", "sm4":
	default:
		return false
	}
	for more {
		var part string
		part, rest, more = strings.Cut(rest, "-")
		if !slices.Contains([]string{
			"40", "64", "128", "192", "256", "ede", "ede3", "cbc", "cfb", "cfb1", "cfb8", "ctr", "ecb", "ofb",
		}, part) {
			return false
		}
	}
	return true
}

func isNetcat(p string) bool {
	switch strings.TrimSuffix(strings.ToLower(p), ".exe") {
	case "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd":
		return true
	}
	return false
}

// commandFlags expands the netcat clusters needed by reverse_shell. Stop at
// a value-taking option: -e/bin/sh contains one option, not flags from the path.
func commandFlags(e Effective) []string {
	out := flagsOf(e.Args)
	if !isNetcat(e.Program) {
		return out
	}
	for i := 0; i < len(e.Args); i++ {
		a := e.Args[i]
		if a == "--" {
			break
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.ContainsRune("ecipswq", rune(c)) {
				out = append(out, "-"+string(c))
				if j == len(a)-1 {
					i++ // the next argument is this option's value
				}
				break
			}
			if !strings.ContainsRune("46bCDdhklNnrtUuvz", rune(c)) {
				break
			}
			out = append(out, "-"+string(c))
		}
	}
	return sortedSet(out)
}

// flagsOf returns the option words of args up to "--", sorted and unique.
func flagsOf(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' {
			k, _, _ := strings.Cut(a, "=")
			if !strings.HasPrefix(k, "--") {
				k = a
			}
			out = append(out, k)
		}
	}
	return sortedSet(out)
}

// bodyOf returns the exact source text Unwrap parsed for e.Inner.
func bodyOf(e Effective) (string, bool) {
	body, _, ok := bodyTree(e)
	return body, ok
}

// bodyTree returns the body and tree retained by Unwrap. Parsed segments
// omit operators, so matching argument parses cannot identify the body:
// a decoy separated by semicolons can match a body containing a pipeline.
func bodyTree(e Effective) (string, *syntax.File, bool) {
	return e.body, e.tree, e.tree != nil
}

// stagePos is the pipeline position of one segment.
type stagePos struct{ pipe, stage int }

type positionedSegment struct {
	stagePos
	source Segment
}

// stager walks the syntax tree in the order of Parse's walker and records
// the pipeline position of every segment Parse produces.
type stager struct {
	b         *factsBuilder
	stages    map[*syntax.Stmt]stagePos
	flat      map[*syntax.BinaryCmd]bool
	ctx       stagePos // position of the enclosing compound stage
	inherit   bool     // inside a compound command with redirections
	inherited int
	out       []positionedSegment
	w         walker
	depth     int
}

// positions returns the pipeline position of each segment of Parse(command).
func (b *factsBuilder) positions(command string, depth int) ([]positionedSegment, error) {
	f, err := parseShell(command, syntax.LangBash)
	if err != nil {
		if f, err = parseShell(command, syntax.LangPOSIX); err != nil {
			return nil, err
		}
	}
	s := stager{
		b: b, stages: map[*syntax.Stmt]stagePos{}, flat: map[*syntax.BinaryCmd]bool{},
		w: walker{printer: syntax.NewPrinter(), src: command}, depth: depth,
	}
	s.visit(f)
	return s.out, nil
}

func isPipe(c syntax.Command) (*syntax.BinaryCmd, bool) {
	bc, ok := c.(*syntax.BinaryCmd)
	return bc, ok && (bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll)
}

// pipeline numbers a pipeline and its stages, flattening a | b | c.
func (s *stager) pipeline(bc *syntax.BinaryCmd) {
	s.b.pipes++
	id, n := s.b.pipes, 0
	var add func(st *syntax.Stmt)
	add = func(st *syntax.Stmt) {
		if inner, ok := isPipe(st.Cmd); ok && len(st.Redirs) == 0 && !st.Negated && !st.Background {
			s.flat[inner] = true
			add(inner.X)
			add(inner.Y)
			return
		}
		s.stages[st] = stagePos{id, n}
		n++
	}
	add(bc.X)
	add(bc.Y)
}

func (s *stager) visit(node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Redirect:
			// As in Unwrap (§6.2): here-document and here-string bodies are data, so a substitution inside
			// one is no segment either.
			if n.Hdoc != nil || n.Op == syntax.WordHdoc {
				return false
			}
		case *syntax.BinaryCmd:
			if _, ok := isPipe(n); ok && !s.flat[n] {
				s.flat[n] = true
				s.pipeline(n)
			}
		case *syntax.Stmt:
			pos, staged := s.stages[n]
			if !staged {
				pos = s.ctx
			}
			if !isCompound(n.Cmd) {
				s.stmt(n, pos)
				return true
			}
			if !staged && len(n.Redirs) == 0 {
				return true
			}
			saved := s.ctx
			s.ctx = pos
			if len(n.Redirs) > 0 {
				s.compound(n)
			} else {
				s.visit(n.Cmd)
			}
			s.ctx = saved
			return false
		case *syntax.CmdSubst:
			s.nested(n.Stmts, false, stagePos{})
			return false
		case *syntax.ProcSubst:
			s.nested(n.Stmts, false, stagePos{})
			return false
		case *syntax.Subshell:
			s.nested(n.Stmts, s.inherit, s.ctx)
			return false
		}
		return true
	})
}

// stmt mirrors walker.stmt: which statements are segments.
func (s *stager) stmt(st *syntax.Stmt, pos stagePos) {
	switch st.Cmd.(type) {
	case *syntax.CallExpr, *syntax.DeclClause:
	case nil:
		if len(st.Redirs) == 0 {
			return
		}
	default:
		return
	}
	if s.inherit {
		s.inherited++
	}
	s.w.segs = s.w.segs[:0]
	s.w.stmt(st, s.depth)
	for _, seg := range s.w.segs {
		s.out = append(s.out, positionedSegment{pos, seg})
	}
}

// compound mirrors walker.compound, including its <none> segment.
func (s *stager) compound(st *syntax.Stmt) {
	for _, r := range st.Redirs {
		s.visit(r)
	}
	saved, before := s.inherit, s.inherited
	savedRedirs := s.w.inherit
	s.w.inherit = append(slices.Clip(savedRedirs), s.w.redirs(st.Redirs)...)
	s.inherit = true
	s.visit(st.Cmd)
	if s.inherited == before {
		s.out = append(s.out, positionedSegment{s.ctx, Segment{
			Program: ProgramNone, Depth: s.depth, Redirs: slices.Clone(s.w.inherit),
		}})
	}
	s.inherit, s.w.inherit = saved, savedRedirs
}

// nested mirrors walker.nested.
func (s *stager) nested(stmts []*syntax.Stmt, inherit bool, ctx stagePos) {
	savedInh, savedCtx := s.inherit, s.ctx
	savedRedirs := s.w.inherit
	if !inherit {
		s.w.inherit = nil
	}
	s.depth++
	s.inherit, s.ctx = inherit, ctx
	for _, st := range stmts {
		s.visit(st)
	}
	s.inherit, s.ctx = savedInh, savedCtx
	s.w.inherit = savedRedirs
	s.depth--
}

// ParseVector is one line of testdata/conformance/classify/parse.jsonl
// (guard-classification §9.1). Exactly one of Segments and Error is set.
type ParseVector struct {
	ID       string           `json:"id"`
	Origin   string           `json:"origin"`
	Status   string           `json:"status,omitempty"`
	Why      string           `json:"why"`
	Cmd      string           `json:"cmd"`
	Segments *[]VectorSegment `json:"segments,omitempty"`
	// Error is "syntax" or "limit:<LimitError.Limit>".
	Error string `json:"error,omitempty"`
}

// VectorSegment is the expected facts of one segment. Args, Wrappers, Flags
// and Pipeline with Stage are checked only when present; Facts always.
type VectorSegment struct {
	Program  string   `json:"program"`
	Args     []string `json:"args,omitempty"`
	Wrappers []string `json:"wrappers,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	Facts    []string `json:"facts,omitempty"`
	Depth    int      `json:"depth,omitempty"`
	Pipeline *int     `json:"pipeline,omitempty"`
	Stage    *int     `json:"stage,omitempty"`
}

// provenance is the header record of ADR 0020 decision 2 on line 1.
type provenance struct {
	Provenance *struct {
		Origin       string `json:"origin"`
		Date         string `json:"date"`
		ClientNames  bool   `json:"reviewed_for_client_names"`
		Confidential bool   `json:"reviewed_for_confidential_content"`
	} `json:"provenance"`
}

// ParseVectors decodes parse vectors in JSON Lines form, for the tests of
// this module and of the platform repository. Line 1 is the provenance header of ADR 0020 decision 2.
// It fails closed: a missing or incomplete header, a header date that is not
// YYYY-MM-DD, an empty file or line, more than one JSON value on a line, an
// unknown field in the header or a vector, a missing id, origin or why, a
// duplicate id, a vector with both or neither of segments and error, and a
// pipeline without a stage are errors. No error echoes the content of a line.
func ParseVectors(data []byte) ([]ParseVector, error) {
	var out []ParseVector
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 2*MaxInputBytes)
	var h provenance
	if !sc.Scan() || !decodeLine(sc.Bytes(), &h) || h.Provenance == nil || strings.TrimSpace(h.Provenance.Origin) == "" ||
		!isDate(h.Provenance.Date) || !h.Provenance.ClientNames || !h.Provenance.Confidential {
		return nil, errors.New("parse vectors: line 1 is not a complete provenance header")
	}
	for n := 2; sc.Scan(); n++ {
		var v ParseVector
		if !decodeLine(sc.Bytes(), &v) {
			return nil, fmt.Errorf("line %d: not a parse vector", n)
		}
		if err := v.check(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("line %d: duplicate id", n)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse vectors: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("parse vectors: no vector")
	}
	return out, nil
}

// decodeLine decodes line, which must be exactly one JSON value without
// unknown fields, into dst.
func decodeLine(line []byte, dst any) bool {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func isDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func (v ParseVector) check() error {
	switch {
	case v.ID == "" || v.Why == "":
		return errors.New("missing id or why")
	case v.Origin != "new" && v.Origin != "v1":
		return errors.New("origin is neither new nor v1")
	case (v.Segments == nil) == (v.Error == ""):
		return errors.New("needs exactly one of segments and error")
	case v.Error != "" && v.Error != "syntax" && !strings.HasPrefix(v.Error, "limit:"):
		return errors.New("error is neither syntax nor limit:<name>")
	}
	if v.Segments != nil {
		for _, s := range *v.Segments {
			if (s.Pipeline == nil) != (s.Stage == nil) {
				return errors.New("pipeline and stage go together")
			}
		}
	}
	return nil
}
