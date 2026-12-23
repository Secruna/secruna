// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// DialectPowerShell names the PowerShell dialect of a shell command
// (guard-classification §6.1 rule 2).
const DialectPowerShell = "powershell"

// dialectPOSIX names the dialect that ClassifyCommand classifies.
const dialectPOSIX = "posix"

// The rows of §6.10 item 2, as the Rule of a segment ("dialect.<row>").
const (
	rowRead        = "read"
	rowPOSIX       = "posix"
	rowNetwork     = "network"
	rowIndirection = "indirection"
	rowDestructive = "destructive"
	rowWrite       = "write"
	rowShell       = "shell" // cmd, powershell, pwsh: the interpreters row of §6.7
)

// ClassifyDialect classifies command in the dialect that the client mapping
// selected (guard-classification §6.1 rule 2):
//
//   - "posix": ClassifyCommand; in addition the body of every cmd /c segment
//     is classified with the piece rule of §6.10;
//   - DialectPowerShell: the piece rule of §6.10. The command is split on ;,
//     |, &&, ||, newlines and the background operator & outside '…', "…" and
//     comments (splitPieces), and each piece is classified by its first word,
//     in any case, against the rows of item 2. Anything else is unknown, and
//     so is a listed POSIX program named with a directory. A piece with a
//     subexpression, a parenthesis or a script block is at least unknown +
//     indirection, and so is a command with a quote or a block comment that
//     is not closed.
//
// Any other dialect is not classified: unknown + indirection with
// ParseError set. Like ClassifyCommand it never executes anything, never
// fails, and applies the limits of §6.1 and §6.9. PowerShell and cmd syntax
// is not parsed (§6.10): the result is a lower bound only for the forms the
// rows name.
func (t *Table) ClassifyDialect(dialect, command string) Result {
	res, _ := t.ClassifyDialectWrites(dialect, command)
	return res
}

// ClassifyDialectWrites is ClassifyDialect with the write paths of the
// pieces: the redirection targets and the path arguments of the destructive
// and write rows (§6.10 items 2 and 3), sorted and unique, as written. A
// `local` result is in scope only when every write path is: a caller that
// checks a scope (§6.6 rule 2.4) needs these, and Result has no member for
// them. The paths are not resolved: a caller treats one that names a
// variable ($HOME, $PROFILE) as outside every scope.
func (t *Table) ClassifyDialectWrites(dialect, command string) (Result, []string) {
	d := dialectRun{t: t}
	switch dialect {
	case dialectPOSIX:
		res := t.ClassifyCommand(command)
		if !strings.Contains(strings.ToLower(command), "cmd") {
			return res, nil
		}
		d.segs, d.hosts, d.limits = res.Segments, res.Hosts, res.Limits
		v := verdict{res.Class, res.Tags}
		v.merge(d.posixCmdBodies(command))
		return d.result(res, v), sortedSet(d.writes)
	case DialectPowerShell:
		text, truncated := truncate(command)
		v := d.run(text, false, 0)
		if truncated {
			d.limits = append(d.limits, LimitInputBytes)
			v.merge(failClosed())
		}
		return d.result(Result{Truncated: truncated}, v), sortedSet(d.writes)
	}
	return Result{Class: ClassUnknown, Tags: []string{TagIndirection}, ParseError: "classify: the dialect is not posix or powershell"}, nil
}

// dialectRun classifies the pieces of one command; its counters run over
// all nesting levels.
type dialectRun struct {
	t      *Table
	segs   []ClassifiedSegment
	hosts  []string
	limits []string
	writes []string
	words  int
	open   bool                      // a quote was not closed
	nested string                    // the parse error of a POSIX piece
	paths  map[string]*regexp.Regexp // compiled path expressions of api_destinations
}

func (d *dialectRun) result(res Result, v verdict) Result {
	switch {
	case res.ParseError != "":
	case d.open:
		res.ParseError = "classify: a quote or a block comment is not closed"
	default:
		res.ParseError = d.nested
	}
	res.Class, res.Tags = v.orRead(), sortedSet(v.tags)
	res.Segments, res.Hosts, res.Limits = d.segs, sortedSet(d.hosts), sortedSet(d.limits)
	return res
}

// run splits text into pieces and classifies them at depth; cmd selects the
// separators and the read list of a cmd body. A text without a piece is not
// read: it is unknown.
func (d *dialectRun) run(text string, cmd bool, depth int) verdict {
	if depth > MaxDepth {
		d.limits = append(d.limits, LimitDepth)
		return failClosed()
	}
	pieces, open := splitPieces(text, cmd)
	var v verdict
	if open {
		d.open = true
		v = failClosed()
	}
	if len(pieces) == 0 {
		v.raise(ClassUnknown)
	}
	for _, p := range pieces {
		if len(d.segs) >= MaxSegments {
			d.limits = append(d.limits, LimitSegments)
			v.merge(failClosed())
			break
		}
		if d.words += len(p.words); d.words > MaxWords {
			d.limits = append(d.limits, LimitWords)
			v.raise(ClassUnknown) // §6.9: the rest is not matched
			break
		}
		v.merge(d.piece(p, cmd, depth))
	}
	return v
}

// piece classifies one piece by its first word and records its segment.
func (d *dialectRun) piece(p dialectPiece, cmd bool, depth int) verdict {
	idx := len(d.segs)
	d.segs = append(d.segs, ClassifiedSegment{})
	seg := ClassifiedSegment{Program: ProgramNone, Depth: depth}
	d.writes = append(d.writes, p.writes...)

	words, v := p.words, verdict{class: ClassUnknown}
	assigned := false
	if !cmd {
		words, assigned = assignmentRHS(words)
	}
	row, body, call := "", false, false
	// The call operator: & with a literal runs that program, & with anything
	// else is indirection.
	if !cmd && len(words) > 0 && !words[0].quoted && strings.HasPrefix(words[0].text, "&") {
		if words[0].text == "&" {
			words = words[1:]
		} else {
			words = append([]dialectWord{{text: words[0].text[1:], dynamic: words[0].dynamic}}, words[1:]...)
		}
		if call = len(words) == 0 || words[0].dynamic; call {
			seg.Program, row, v = ProgramDynamic, rowIndirection, failClosed()
		}
	}
	texts := make([]string, 0, len(words))
	for _, w := range words {
		texts = append(texts, w.text)
	}
	if len(texts) > 0 && !call {
		args := texts[1:]
		seg.Program, row = pieceProgram(texts[0], cmd)
		switch row {
		case rowRead:
			v.class = ClassRead
		case rowPOSIX:
			sub := d.t.ClassifyCommand(posixQuote(seg.Program, args))
			v = verdict{sub.Class, sub.Tags}
			if slices.ContainsFunc(words, func(w dialectWord) bool { return w.dynamic }) {
				v.merge(failClosed())
			}
			d.hosts, d.limits = append(d.hosts, sub.Hosts...), append(d.limits, sub.Limits...)
			if d.nested == "" {
				d.nested = sub.ParseError
			}
			if len(sub.Segments) > 0 {
				seg.Subcommand, seg.Rule = sub.Segments[0].Subcommand, sub.Segments[0].Rule
			}
			// a word with a directory names a file of that name, not the
			// listed program: item 3, never below unknown
			if strings.ContainsAny(texts[0], `/\`) && rank(v.class) < rank(ClassUnknown) {
				v.class, seg.Rule = ClassUnknown, "dialect.program-file"
			}
		case rowNetwork:
			v.tags = []string{TagNetwork}
		case rowIndirection:
			v = failClosed()
		case rowDestructive, rowWrite:
			v.class = ClassLocal
			if row == rowDestructive {
				v.tags = []string{"destructive"}
			}
			d.writes = append(d.writes, pathArgs(args)...)
		case rowShell:
			v = failClosed()
			if text, ok := cmdBody(seg.Program, args); ok {
				body = true
				v.merge(d.run(text, true, depth+1))
			}
		}
		if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "-EncodedCommand") }) {
			v.merge(failClosed())
		}
	}
	if assigned {
		v.raise(ClassUnknown) // retain the RHS effects without treating assignment as read
	}
	if p.subst { // substitution or splatting: unknown + indirection
		v.merge(failClosed())
	}
	// §7.3 on the URL literals of a piece that is not read or local. A POSIX
	// piece has the rules of ClassifyCommand and a cmd body its own pieces.
	if v.class == ClassUnknown && row != rowPOSIX && !body {
		urls := urlLiterals(texts)
		for _, u := range urls {
			d.hosts = append(d.hosts, u.host)
		}
		if d.outbound(urls, d.t.dialectWriteMarker(texts)) {
			v.raise(ClassOutbound, TagNetwork)
		}
	}
	if len(p.writes) > 0 && v.class == ClassRead {
		v.class = ClassLocal // §6.6 rule 2.4 without the scope
	}
	if row != "" && seg.Rule == "" {
		seg.Rule = "dialect." + row
	}
	seg.Class, seg.Tags = v.class, sortedSet(v.tags)
	d.segs[idx] = seg
	return v
}

// assignmentRHS exposes a simple $variable = command for effect tagging.
// It accepts whitespace around =, preserves the unknown floor at the caller,
// and does not evaluate the variable or recursively parse expressions.
func assignmentRHS(words []dialectWord) ([]dialectWord, bool) {
	if len(words) == 0 || words[0].quoted || !words[0].dynamic || !strings.HasPrefix(words[0].text, "$") {
		return words, false
	}
	idx, eq := 0, strings.IndexByte(words[0].text, '=')
	if eq < 0 {
		if len(words) < 2 || words[1].quoted || !strings.HasPrefix(words[1].text, "=") {
			return words, false
		}
		idx, eq = 1, 0
	}
	rhs := words[idx].text[eq+1:]
	if rhs == "" {
		return words[idx+1:], true
	}
	first := dialectWord{text: rhs, dynamic: strings.ContainsAny(rhs, "$@({")}
	return append([]dialectWord{first}, words[idx+1:]...), true
}

// pieceProgram returns the first word as a program name (lower case,
// without .exe) and its row of §6.10 item 2; cmd selects the cmd read list.
// A word with a directory names a program file, never a cmdlet or an alias:
// it has a row only when it is one of the POSIX programs or a shell.
func pieceProgram(word string, cmd bool) (prog, row string) {
	prog = strings.ToLower(word)
	i := strings.LastIndexAny(prog, `/\`)
	prog = strings.TrimSuffix(prog[i+1:], ".exe")
	switch prog {
	case "git", "npm", "pnpm", "yarn", "dotnet", "cargo", "go", "python", "node", "kubectl", "terraform", "az", "aws", "gh", "docker":
		return prog, rowPOSIX
	case "cmd", "powershell", "pwsh":
		return prog, rowShell
	}
	if i >= 0 {
		return prog, ""
	}
	read := []string{
		"get-childitem", "gci", "ls", "dir", "get-content", "gc", "cat", "type", "select-string", "sls", "get-item",
		"test-path", "get-location", "pwd", "resolve-path", "measure-object", "get-command", "get-process",
		"write-output", "echo", "write-host",
	}
	if cmd {
		read = []string{"dir", "type", "echo", "where", "findstr"}
	}
	switch prog {
	case "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget", "start-bitstransfer":
		row = rowNetwork
	case "invoke-expression", "iex", "start-process":
		row = rowIndirection
	case "remove-item", "rm", "del", "rd":
		row = rowDestructive
	case "set-content", "add-content", "out-file", "new-item", "copy-item", "move-item":
		row = rowWrite
	default:
		if slices.Contains(read, prog) {
			row = rowRead
		}
	}
	return prog, row
}

// posixQuote writes the words as a POSIX command line in which every word
// is a literal.
func posixQuote(prog string, args []string) string {
	var b strings.Builder
	b.WriteString(prog)
	for _, w := range args {
		b.WriteString(" '")
		b.WriteString(strings.ReplaceAll(w, "'", `'\''`))
		b.WriteByte('\'')
	}
	return b.String()
}

// pathArgs returns the words that are not options, the members of a
// comma-separated list one by one. The value of an option that is not a path
// (-Value text) is included: the list errs towards more write paths.
func pathArgs(args []string) (out []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		for _, p := range strings.Split(a, ",") {
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// dialectURL is one http or https URL literal of a piece.
type dialectURL struct{ host, path string }

// urlLiterals returns the URL literals in words, in the order found. A URL
// ends at white space or a quote.
func urlLiterals(words []string) (out []dialectURL) {
	for _, w := range words {
		for off := 0; ; {
			i := strings.Index(w[off:], "://")
			if i < 0 {
				break
			}
			i += off
			off = i + 3
			start := i - 4
			if i >= 5 && strings.EqualFold(w[i-5:i], "https") {
				start = i - 5
			} else if i < 4 || !strings.EqualFold(w[i-4:i], "http") {
				continue
			}
			end := min(len(w), start+maxURLBytes)
			if j := strings.IndexAny(w[off:end], " \t\r\n'\"`"); j >= 0 {
				end = off + j
			}
			if u, err := url.Parse(w[start:end]); err == nil && u.Hostname() != "" {
				out = append(out, dialectURL{strings.ToLower(u.Hostname()), u.Path})
			}
			off = end // a URL inside a URL is a part of it; every byte is parsed once
		}
	}
	return out
}

// maxURLBytes bounds one URL literal; a longer one is cut.
const maxURLBytes = 2048

// outbound reports whether a URL matches a host row of api_destinations
// (§7.3): the host is the row's name, a "*." suffix glob or "*", and the path
// matches the row's expression. A row with needs_write applies only when
// marked. When marked, a host that a row names (not "*") is enough, whatever
// the path: a write to a messaging or comment API host is outbound even when
// its path is elided or unknown ("hooks.slack.com/...").
// body_matches is not evaluated and an expression that does not compile
// matches: both err towards outbound.
func (d *dialectRun) outbound(urls []dialectURL, marked bool) bool {
	for _, row := range d.t.APIDestinations {
		host, _ := row["host"].(string)
		if needs, _ := row["needs_write"].(bool); host == "" || needs && !marked {
			continue
		}
		expr, _ := row["path"].(string)
		for _, u := range urls {
			if host != "*" && host != u.host && (!strings.HasPrefix(host, "*.") || !strings.HasSuffix(u.host, host[1:])) {
				continue
			}
			if marked && host != "*" {
				return true
			}
			re, seen := d.paths[expr]
			if !seen {
				re, _ = regexp.Compile(expr) // nil when it does not compile
				if d.paths == nil {
					d.paths = map[string]*regexp.Regexp{}
				}
				d.paths[expr] = re
			}
			if re == nil || re.MatchString(u.path) {
				return true
			}
		}
	}
	return false
}

// dialectWriteMarker reports whether the words carry a write marker: a word
// or an option of the table's write_markers (POST, -d, -XPOST) or one of the
// PowerShell parameters -Body, -InFile and -Form.
func (t *Table) dialectWriteMarker(args []string) bool {
	wm := &t.WriteMarkers
	for _, a := range args {
		up := strings.ToUpper(a)
		if slices.Contains(wm.Words, up) || slices.Contains(wm.Options, a) ||
			slices.Contains([]string{"-BODY", "-INFILE", "-FORM"}, up) ||
			strings.HasPrefix(a, "-X") && slices.Contains(wm.Words, up[2:]) {
			return true
		}
	}
	return false
}

// dialectWord is one word of a piece after quote removal.
type dialectWord struct {
	text    string
	quoted  bool // a part of the word was quoted
	dynamic bool // PowerShell: a variable, splat, subexpression or block outside '…'
}

// dialectPiece is one command of a PowerShell line or of a cmd body.
type dialectPiece struct {
	words  []dialectWord
	writes []string // the targets of > and >>
	subst  bool     // PowerShell: a subexpression, parenthesis, script block or splat
}

// pieceScanner builds the pieces of splitPieces.
type pieceScanner struct {
	pieces []dialectPiece
	cur    dialectPiece
	word   dialectWord
	text   []byte // the text of word so far
	has    bool   // a word has begun
	redir  bool   // the next word is a redirection target
}

func (s *pieceScanner) add(ch byte) {
	s.text = append(s.text, ch)
	s.has = true
}

func (s *pieceScanner) endWord() {
	s.word.text = string(s.text)
	switch {
	case !s.has:
		return
	case !s.redir:
		s.cur.words = append(s.cur.words, s.word)
	case !strings.EqualFold(s.word.text, "$null") && !strings.EqualFold(s.word.text, "nul"):
		s.cur.writes = append(s.cur.writes, s.word.text)
	}
	s.word, s.text, s.has, s.redir = dialectWord{}, s.text[:0], false, false
}

func (s *pieceScanner) endPiece() {
	s.endWord()
	if len(s.cur.words) > 0 || len(s.cur.writes) > 0 {
		s.pieces = append(s.pieces, s.cur)
	}
	s.cur, s.redir = dialectPiece{}, false
}

// redirect reads the operator at the start of rest (>, >>, with a stream
// merge such as >&1) and returns how many more bytes it has. A stream number
// or * directly before it belongs to the operator.
func (s *pieceScanner) redirect(rest string) int {
	if t := s.text; s.has && !s.word.quoted && len(t) == 1 && (t[0] == '*' || t[0] >= '0' && t[0] <= '9') {
		s.word, s.text, s.has = dialectWord{}, s.text[:0], false
	}
	s.endWord()
	n := 1
	if len(rest) > 1 && rest[1] == '>' {
		n = 2
	}
	if len(rest) > n+1 && rest[n] == '&' && rest[n+1] >= '0' && rest[n+1] <= '9' {
		return n + 1 // a merge of streams writes no file
	}
	s.redir = true
	return n - 1
}

// quoteAt returns the quote at the start of rest, ' or ", and its length in
// bytes. PowerShell also quotes with U+2018 to U+201B like ' and with U+201C
// to U+201E like ", interchangeably with the ASCII characters; a cmd body
// quotes with " only.
func quoteAt(rest string, cmd bool) (q byte, n int) {
	switch {
	case rest == "":
	case rest[0] == '"':
		return '"', 1
	case cmd:
	case rest[0] == '\'':
		return '\'', 1
	case len(rest) >= 3 && rest[0] == 0xE2 && rest[1] == 0x80 && rest[2] >= 0x98 && rest[2] <= 0x9B:
		return '\'', 3
	case len(rest) >= 3 && rest[0] == 0xE2 && rest[1] == 0x80 && rest[2] >= 0x9C && rest[2] <= 0x9E:
		return '"', 3
	}
	return 0, 0
}

// commentEnd returns the index after a PowerShell comment that starts at
// text[i]: a # comment ends before the next line break, a <# … #> comment
// after its #>. ok is false for a block comment that is not closed.
func commentEnd(text string, i int) (end int, ok bool) {
	if text[i] == '#' {
		if j := strings.IndexAny(text[i:], "\r\n"); j >= 0 {
			return i + j, true
		}
		return len(text), true
	}
	if j := strings.Index(text[i+2:], "#>"); j >= 0 {
		return i + 2 + j + 2, true
	}
	return len(text), false
}

// splitPieces splits text into pieces and their words (§6.10 item 1).
// PowerShell: the separators are ;, |, &&, ||, newlines and a single & after
// the first word of a piece (the background operator of PowerShell 7; as the
// first word & is the call operator); '…' and "…" quote (quoteAt), a
// backtick escapes the next character outside '…', and # and <# … #> at the
// start of a word are comments. A cmd body: the separators are &, &&, ||, |
// and newlines; "…" quotes and ^ escapes outside it. open reports a quote or
// a block comment that is not closed.
func splitPieces(text string, cmd bool) (pieces []dialectPiece, open bool) {
	var s pieceScanner
	esc := byte('`')
	if cmd {
		esc = '^'
	}
	var quote byte
	for i := 0; i < len(text); i++ {
		ch, next := text[i], byte(0)
		if i+1 < len(text) {
			next = text[i+1]
		}
		q, n := quoteAt(text[i:], cmd)
		switch {
		case quote == '\'':
			if q == '\'' {
				quote, i = 0, i+n-1
			} else {
				s.add(ch)
			}
		case quote == '"' && q == '"':
			quote, i = 0, i+n-1
		case quote == '"' && (cmd || ch != esc || next == 0):
			if !cmd && ch == '$' {
				s.word.dynamic = true
				s.cur.subst = s.cur.subst || next == '('
			}
			s.add(ch)
		case ch == esc && next != 0: // also "…`x…" in PowerShell
			if quote != 0 || (next != '\n' && next != '\r') {
				s.add(next)
			}
			i++
		case q != 0:
			quote, s.has, s.word.quoted, i = q, true, true, i+n-1
		case !cmd && !s.has && (ch == '#' || ch == '<' && next == '#'):
			end, ok := commentEnd(text, i)
			open = open || !ok
			i = end - 1
		case ch == ' ' || ch == '\t':
			s.endWord()
		case ch == '\n' || ch == '\r' || (ch == ';' && !cmd):
			s.endPiece()
		case ch == '|' || (ch == '&' && (cmd || next == '&' || s.has || len(s.cur.words) > 0 || len(s.cur.writes) > 0)):
			s.endPiece()
			if next == ch {
				i++
			}
		case ch == '&': // a leading call operator is separate even in &'literal'
			s.add(ch)
			s.endWord()
		case ch == '>':
			i += s.redirect(text[i:])
		default:
			if !cmd && ch == '@' && !s.has {
				s.word.dynamic, s.cur.subst = true, true // splatted arguments
			}
			if !cmd && (ch == '$' || ch == '(' || ch == '{') {
				s.word.dynamic = true
				s.cur.subst = s.cur.subst || ch != '$' || next == '('
			}
			s.add(ch)
		}
	}
	s.endPiece()
	return s.pieces, open || quote != 0
}
