// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// The text sources of bitbucket_untrusted_text besides refSourcePRAPI and
// refSourceCustom (evidence source).
const (
	textSourceGitLog = "git_log"
	textSourceMerge  = "merge_message"
)

// The sinks of bitbucket_untrusted_text (evidence sink).
const (
	sinkPrompt  = "prompt"
	sinkArgs    = "args"
	sinkEval    = "eval"
	sinkShell   = "shell_string"
	sinkHeredoc = "heredoc"
	// sinkUnquoted is an expansion outside quotes, which the shell splits
	// into words and globs (GitLab CI only).
	sinkUnquoted = "unquoted"
)

// The details of the detector's unassessed records (fixed text, SEC-4).
const (
	detailTextLine = "a script line of the step cannot be judged"
	detailTextPipe = "a pipe in a step that reads contributor text may run an agent"
	detailTextVars = "the custom-pipeline variables of the agent step cannot be read"
)

// BitbucketUntrustedText is the detector bitbucket_untrusted_text of
// SCN-644: in a Bitbucket Pipelines step that calls an agent CLI,
// contributor-controlled text (a custom-pipeline variable, the pull-request
// API, git log output, the merge commit message) that reaches the prompt or
// an argument of the agent, directly, through a shell variable, a file
// written from it, a pipe or a here-document, or that eval, sh -c, bash -c
// or a here-document fed to an interpreter evaluates as code. It reads the
// ci_job and ci_step nodes of the Bitbucket parser.
type BitbucketUntrustedText struct{}

// Name is the detector name used in rule files.
func (BitbucketUntrustedText) Name() string { return "bitbucket_untrusted_text" }

// Version is the detector version.
func (BitbucketUntrustedText) Version() int { return 1 }

// Kinds lists the node kinds the detector reads.
func (BitbucketUntrustedText) Kinds() []string {
	return []string{model.KindCIJob, model.KindCIStep}
}

// CheckParams validates the params: agent_clis, the name of a data list of
// "<program> <marker>" entries. Unknown keys are errors.
func (BitbucketUntrustedText) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// textPlatform is what a CI platform sets for the walk of textStep.
type textPlatform struct {
	// literal and commandSource let platforms classify compile-time text
	// and command output without changing other platforms' source lists.
	literal       func(string) string
	commandSource func(string) string
	// blank blanks the single-quoted text that the shell does not expand;
	// nil is blankSingle.
	blank func(string) string
	// named is the source of the contributor text that a variable of the
	// platform holds; "" when none.
	named func(name string) string
	// varRef matches a variable reference, with the name in group 1 or 2; nil
	// is shell().varRef.
	varRef *regexp.Regexp
	// printed: git log, git show and the pull-request API print
	// contributor text.
	printed bool
	// shellOf names the shell a phase runs in; phases with one name share
	// shell variables.
	shellOf func(phase string) string
	// unquoted: an unquoted expansion is a sink.
	unquoted bool
	// paths are the words that expand to the path of a file with
	// contributor text: as an unquoted word they split nothing.
	paths []string
	// hit is the hit of the command seg of the step node n (position i).
	hit func(s *textStep, n model.Node, i int, sink, src, seg string) DetectHit
}

// refs is the pattern of a variable reference.
func (p textPlatform) refs() *regexp.Regexp {
	if p.varRef != nil {
		return p.varRef
	}
	return shell().varRef
}

// textStep is the state of one step (ci_job) while its lines are walked.
type textStep struct {
	p        textPlatform
	job      model.Value
	vars     map[string]string // shell variable -> source
	files    map[string]string // file written from contributor text -> source
	fixed    map[string]bool   // platform variables a line replaced with plain text; nil: not tracked
	compound bool              // a compound command was seen: a later line may not run
	phase    string
	agent    bool   // the step calls an agent CLI
	pipe     bool   // the step runs a pipe
	saw      bool   // a command of the step reads contributor text
	script   bool   // a command of the step runs a script file, which is not read
	unparsed string // reason of a line that cannot be judged
	hits     []DetectHit
}

// Detect runs on one unit: the steps of Bitbucket Pipelines, each walked in
// line order. A step that calls no agent yields no hit.
func (BitbucketUntrustedText) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	jobs, order, byJob := bitbucketSteps(nodes)
	var out DetectOutput
	for _, k := range order {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		file, _, _ := strings.Cut(k, "\x00")
		env, _ := jobs[k].Get("reachable_variables")
		custom, _ := env.Get("env")
		var names []string
		for _, m := range custom.Members() {
			names = append(names, m.Key)
		}
		s := &textStep{job: jobs[k], files: map[string]string{}, p: bitbucketText(names)}
		s.walk(nodes, byJob[k], clis)
		// A line that cannot be read may be the agent call itself, so it
		// leaves the step not assessed whether or not an agent was seen.
		if s.unparsed != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: s.unparsed, Detail: detailTextLine})
		}
		switch {
		case s.agent:
			out.Hits = append(out.Hits, s.hits...)
			if custom.IsUnknown() {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: unjudged(custom), Detail: detailTextVars})
			}
		case s.pipe && s.saw:
			out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: reasonUnsupported, Detail: detailTextPipe})
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// bitbucketSteps groups the Bitbucket Pipelines nodes: the ci_job node of
// each step by "file\x00id", the step keys in model order, and the
// positions of the ci_step nodes of each step.
func bitbucketSteps(nodes []model.Node) (map[string]model.Value, []string, map[string][]int) {
	jobs := map[string]model.Value{}
	var order []string
	byJob := map[string][]int{}
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != bitbucketPlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIJob:
			jobs[n.File+"\x00"+stringAt(root, "id")] = root
		case model.KindCIStep:
			k := n.File + "\x00" + stringAt(root, "job")
			if _, seen := byJob[k]; !seen {
				order = append(order, k)
			}
			byJob[k] = append(byJob[k], i)
		}
	}
	return jobs, order, byJob
}

// bitbucketText is the platform of bitbucket_untrusted_text: the
// custom-pipeline variables, git log and the pull-request API are
// contributor text; script and after-script are separate shells.
func bitbucketText(custom []string) textPlatform {
	return textPlatform{
		named: func(name string) string {
			if slices.Contains(custom, name) {
				return refSourceCustom
			}
			return ""
		},
		printed: true,
		shellOf: func(phase string) string { return phase },
		hit:     bitbucketTextHit,
	}
}

// walk reads the lines of one step. Phases that run in separate shells do
// not share shell variables; files carry over.
func (s *textStep) walk(nodes []model.Node, steps []int, clis []agentCLI) {
	for _, i := range steps {
		root := nodes[i].Root()
		if phase := s.p.shellOf(stringAt(root, "phase")); phase != s.phase || s.vars == nil {
			s.phase, s.vars = phase, map[string]string{}
			s.fixed, s.compound = map[string]bool{}, false
		}
		if pipe, _ := root.Get("pipe"); pipe.Kind() != model.KindNull {
			s.pipe = true
			continue
		}
		run, _ := root.Get("run")
		text, ok := run.Str()
		if !ok {
			if run.Kind() != model.KindNull {
				s.unparsed = cmp.Or(s.unparsed, unjudged(run))
			}
			continue
		}
		s.walkText(nodes[i], i, text, clis, 0)
	}
}

// walkText also reads here-documents used as shell programs. A quoted
// delimiter prevents expansion by the parent, but the child still runs the
// body. Findings retain the location of the containing script item.
func (s *textStep) walkText(n model.Node, i int, text string, clis []agentCLI, depth int) {
	if depth >= 16 {
		s.unparsed = cmp.Or(s.unparsed, reasonUnsupported)
		return
	}
	for text != "" {
		head, body, rest, expands := cutHeredoc(text)
		prev, catDoc := "", false
		for _, c := range shellCommands(head) {
			stdin := ""
			if c.piped {
				stdin = prev
			}
			words := commandWords(shellWords(c.text))
			hasDoc := opensHeredoc(c.text)
			// The document is the program of a shell that reads it directly
			// or through cat.
			program := (hasDoc || (c.piped && catDoc)) && readsProgram(words)
			catDoc = hasDoc && len(words) > 0 && path.Base(words[0]) == "cat"
			isDoc := expands && (hasDoc || program)
			if isDoc {
				stdin = cmp.Or(s.taintOf(body), stdin)
			}
			prev = s.command(n, i, c.text, stdin, isDoc, clis)
			s.override(c)
			if body != "" && program {
				// Child assignments cannot overwrite the parent's variables;
				// file writes and detection state remain shared.
				parent, fixed, compound := s.vars, s.fixed, s.compound
				s.vars, s.fixed = maps.Clone(parent), maps.Clone(fixed)
				s.walkText(n, i, body, clis, depth+1)
				s.vars, s.fixed, s.compound = parent, fixed, compound
			}
		}
		text = rest
	}
}

// shellDocumentCode recognises a shell reading its program from a
// here-document, excluding input supplied to a -c command or a script file.
func shellDocumentCode(seg string) bool {
	return opensHeredoc(seg) && readsProgram(commandWords(shellWords(seg)))
}

// readsProgram reports whether the command is a shell that reads its program
// from standard input: it has no -c string and no script file. Redirections
// and the arguments of options are skipped.
func readsProgram(words []string) bool {
	if len(words) == 0 || !isShell(path.Base(words[0])) {
		return false
	}
	stdin := false
	for k := 1; k < len(words); k++ {
		w := words[k]
		redirect := strings.TrimLeft(w, "0123456789")
		switch {
		case strings.HasPrefix(redirect, "<") || strings.HasPrefix(redirect, ">"):
			if strings.Trim(redirect, "<>|-") == "" {
				k++ // the target is the next word
			}
		case w == "--rcfile" || w == "--init-file":
			k++
		case w == "--" && stdin:
			return true
		case strings.HasPrefix(w, "--"):
		case strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+"):
			if strings.Contains(w, "c") {
				return false
			}
			stdin = stdin || strings.Contains(w, "s")
			if strings.ContainsAny(w, "oO") {
				k++ // the option name
			}
		default:
			return stdin
		}
	}
	return true
}

// command reads one simple command with the source of its standard input
// ("" when trusted); it records a hit when contributor text reaches a sink,
// and returns the source of the command's output.
func (s *textStep) command(n model.Node, i int, seg, stdin string, heredoc bool, clis []agentCLI) string {
	blank := blankSingle
	if s.p.blank != nil {
		blank = s.p.blank
	}
	cmd := afterKeywords(seg)
	words := shellWords(blank(cmd))
	if m := assignment(words, cmd); m != nil {
		if src := s.source(m[2]); src != "" {
			s.vars[m[1]], s.saw = src, true
		} else {
			delete(s.vars, m[1])
		}
		if s.p.unquoted {
			if src := s.unquoted(m[1]+"="+m[2], 0); src != "" {
				s.hits = append(s.hits, s.p.hit(s, n, i, sinkUnquoted, src, seg))
			}
		}
		return ""
	}
	for len(words) > 0 && isAssign(words[0]) {
		words = words[1:]
	}
	if len(words) == 0 {
		return ""
	}
	for k, w := range words {
		f := ""
		switch {
		case w == "<" && k+1 < len(words):
			f = words[k+1]
		case strings.HasPrefix(w, "<") && !strings.HasPrefix(w, "<<"):
			f = w[1:]
		}
		stdin = cmp.Or(stdin, s.files[f])
	}
	out := cmp.Or(s.cmdSource(cmd), s.source(cmd), stdin)
	if out != "" {
		s.saw = true
		if f := outputFile(words); f != "" {
			s.files[f] = out
		}
	}

	sink, src := "", ""
	prog := path.Base(words[0])
	agent := agentOf(words, clis) != ""
	s.script = s.script || (!agent && runsScriptFile(words))
	switch {
	case agent:
		s.agent = true
		if stdin != "" {
			sink, src = sinkPrompt, stdin
			break
		}
		for _, w := range words[1:] {
			if src = s.taintOf(w); src != "" {
				sink = sinkPrompt
				if strings.HasPrefix(w, "-") {
					sink = sinkArgs
				}
				break
			}
		}
	case prog == "eval":
		sink, src = sinkEval, s.taintOf(strings.Join(words[1:], " "))
	case isShell(prog) && slices.Contains(words[1:], "-c"):
		// With -c the shell runs the string; a here-document is then
		// the input of that string's command, not code.
		if k := slices.Index(words, "-c"); k+1 < len(words) {
			sink, src = sinkShell, s.taintOf(words[k+1])
		}
	case heredoc && (readsProgram(commandWords(shellWords(cmd))) || readsCode(prog)):
		sink, src = sinkHeredoc, stdin
	}
	if src == "" && s.p.unquoted {
		if src = s.unquoted(cmd, 0); src != "" {
			sink = sinkUnquoted
		}
	}
	if sink != "" && src != "" {
		s.hits = append(s.hits, s.p.hit(s, n, i, sink, src, seg))
	}
	return out
}

// assignment is the match of a command that only assigns one variable (the
// name, then the value), or nil.
func assignment(words []string, seg string) []string {
	if len(words) == 1 || (len(words) == 2 && words[0] == "export") {
		return shell().assign.FindStringSubmatch(seg)
	}
	return nil
}

// override records in fixed a platform variable that c, a line that always
// runs in this shell, replaces with plain text. Any other command that names
// the variable without expanding it may set it again.
func (s *textStep) override(c shellCommand) {
	if s.fixed == nil {
		return
	}
	words := shellWords(blankSingle(c.text))
	s.compound = s.compound || strings.Contains(c.text, "()") || slices.ContainsFunc(words, opensCompound)
	if m := assignment(words, c.text); m != nil && !strings.ContainsAny(m[2], "$`") && s.source(m[2]) == "" {
		if !s.compound && !c.chained && s.p.named(m[1]) != "" {
			s.fixed[m[1]] = true
		}
		return
	}
	if len(s.fixed) == 0 {
		return
	}
	rest := s.p.refs().ReplaceAllString(c.text, "")
	maps.DeleteFunc(s.fixed, func(name string, _ bool) bool { return strings.Contains(rest, name) })
}

// opensCompound reports whether the word w opens a compound command, whose
// lines may not run or run in another shell.
func opensCompound(w string) bool {
	switch w {
	case "if", "for", "while", "until", "case", "select", "function", "{":
		return true
	}
	return strings.HasPrefix(w, "(")
}

// source is the source of the contributor text that text expands, outside
// single quotes; "" when none.
func (s *textStep) source(text string) string {
	if s.p.literal != nil {
		if src := s.p.literal(text); src != "" {
			return src
		}
	}
	return s.taintOf(blankSingle(text))
}

// taintOf is the source of the first variable reference of text that holds
// contributor text, else of the first command substitution that reads it.
func (s *textStep) taintOf(text string) string {
	if s.p.literal != nil {
		if src := s.p.literal(text); src != "" {
			return src
		}
	}
	for _, m := range s.p.refs().FindAllStringSubmatch(text, -1) {
		name := cmp.Or(m[1], m[2])
		if src := s.p.named(name); src != "" && !s.fixed[name] {
			return src
		}
		if src := s.vars[name]; src != "" {
			return src
		}
	}
	for _, inner := range substitutions(text) {
		for _, c := range shellSegments(inner) {
			if src := s.cmdSource(c); src != "" {
				return src
			}
		}
		if src := s.taintOf(inner); src != "" {
			return src
		}
	}
	return ""
}

// cmdSource is the source of the contributor text that a simple command
// prints: a read of the pull-request API, git log or git show (when the
// platform prints such text), or a file written from such text; "" when
// none.
func (s *textStep) cmdSource(seg string) string {
	if s.p.commandSource != nil {
		if src := s.p.commandSource(seg); src != "" {
			return src
		}
	}
	words := shellWords(seg)
	for len(words) > 0 && isAssign(words[0]) {
		words = words[1:]
	}
	if len(words) == 0 {
		return ""
	}
	if s.p.printed && strings.Contains(seg, prAPIResource) {
		return refSourcePRAPI
	}
	if s.p.printed && words[0] == "git" {
		args := words[1:]
		for len(args) > 1 && (args[0] == "-C" || args[0] == "-c") {
			args = args[2:]
		}
		if len(args) > 0 && (args[0] == "log" || args[0] == "show") {
			// In a pull-requests run Bitbucket checks out the merge commit
			// it made, so the tip's message is the merge commit message.
			tip := args[0] == "show" || slices.ContainsFunc(args, func(a string) bool {
				return a == "-1" || a == "-n1" || a == "--max-count=1"
			})
			if tip && strings.HasPrefix(stringAt(s.job, "pipeline"), "pull-requests/") {
				return textSourceMerge
			}
			return textSourceGitLog
		}
	}
	for _, w := range words[1:] {
		if src := s.files[strings.TrimPrefix(w, "<")]; src != "" {
			return src
		}
	}
	return ""
}

// bitbucketTextHit is the hit of the command seg of the step node n
// (position i).
func bitbucketTextHit(s *textStep, n model.Node, i int, sink, src, seg string) DetectHit {
	str := func(v string) model.Value { return model.NewString(v, "", model.Loc{}) }
	return DetectHit{
		Subject:  i,
		Location: lineLocation(n),
		Evidence: map[string]model.Value{
			"file":       str(n.File),
			"pipeline":   str(stringAt(s.job, "pipeline")),
			"step":       str(cmp.Or(stringAt(s.job, "name"), stringAt(n.Root(), "job"))),
			"source":     str(src),
			"api_caller": str(notAssessed),
			"sink":       str(sink),
			"line":       str(seg),
		},
	}
}

// cutHeredoc cuts text at its first here-document: head ends with the line
// of the operator, body is the document (heredoc is false when the
// delimiter is quoted, so that the body is not expanded, or when there is
// none), rest follows the closing line.
func cutHeredoc(text string) (head, body, rest string, heredoc bool) {
	m := shell().heredoc.FindStringSubmatchIndex(text)
	for m != nil && m[0] > 0 && text[m[0]-1] == '<' { // <<< is a here-string
		next := shell().heredoc.FindStringSubmatchIndex(text[m[1]:])
		if next == nil {
			m = nil
			break
		}
		for k := range next {
			if next[k] >= 0 {
				next[k] += m[1]
			}
		}
		m = next
	}
	if m == nil {
		return text, "", "", false
	}
	eol := strings.IndexByte(text[m[1]:], '\n')
	if eol < 0 {
		return text, "", "", false
	}
	head, after := text[:m[1]+eol], text[m[1]+eol+1:]
	delim := text[m[4]:m[5]]
	lines := strings.SplitAfter(after, "\n")
	end := slices.IndexFunc(lines, func(l string) bool { return strings.TrimSpace(l) == delim })
	if end < 0 {
		end = len(lines)
	}
	body = strings.Join(lines[:end], "")
	if end < len(lines) {
		rest = strings.Join(lines[end+1:], "")
	}
	return head, body, rest, m[3] == m[2]
}

// blankSingle replaces the text inside single quotes (outside double quotes
// and command substitutions) with underscores: the shell does not expand it.
func blankSingle(text string) string {
	b := []byte(text)
	double, depth := false, 0
	for k := 0; k < len(b); k++ {
		switch c := b[k]; {
		case c == '\\':
			k++
		case c == '$' && k+1 < len(b) && b[k+1] == '(':
			depth++
			k++
		case c == ')' && depth > 0:
			depth--
		case depth > 0:
		case c == '"':
			double = !double
		case c == '\'' && !double:
			for k++; k < len(b) && b[k] != '\''; k++ {
				b[k] = '_'
			}
		}
	}
	return string(b)
}

// unquoted is the source of the first contributor text that the simple
// command seg expands where the shell splits it into words; "" when none.
// Quoted text and words that are not split count only for the command
// substitutions they hold, whose contents are commands of their own.
func (s *textStep) unquoted(seg string, depth int) string {
	if depth >= maxShellDepth {
		s.unparsed = cmp.Or(s.unparsed, reasonUnsupported)
		return ""
	}
	text, inner := blankQuoted(afterKeywords(seg))
	split, whole := splitWords(shellWords(text))
	split = slices.DeleteFunc(split, func(w string) bool { return slices.Contains(s.p.paths, w) })
	if src := s.taintOf(strings.Join(split, " ")); src != "" {
		return src
	}
	for _, w := range whole {
		inner = append(inner, substitutions(w)...)
	}
	for _, body := range inner {
		for _, c := range shellSegments(body) {
			if src := s.unquoted(c, depth+1); src != "" {
				return src
			}
		}
	}
	return ""
}

// splitWords separates the words of a simple command that the shell splits
// after expansion from those it keeps whole: prefix assignments, the inside
// of [[ … ]] and the word of case.
func splitWords(words []string) (split, whole []string) {
	if len(words) > 1 && words[0] == "case" {
		return slices.Clone(words[2:]), words[1:2]
	}
	k := 0
	if len(words) > 0 && words[0] == "[[" {
		k = slices.Index(words, "]]") + 1 // 0 when it is not closed
	} else {
		for k < len(words) && isAssign(words[k]) {
			k++
		}
	}
	return slices.Clone(words[k:]), words[:k]
}

// beforeCommand reports whether a command may follow word directly: a shell
// keyword or time.
func beforeCommand(word string) bool { return word == "time" || shellKeyword(word) }

// afterKeywords is the simple command seg without the shell keywords before
// it.
func afterKeywords(seg string) string {
	for {
		k := strings.IndexAny(seg, " \t")
		if k < 0 || !beforeCommand(seg[:k]) {
			return seg
		}
		seg = strings.TrimLeft(seg[k:], " \t")
	}
}

// runsScriptFile reports whether a simple command runs a script file that
// the walk does not read: a program named *.sh or by a relative path,
// source, or a shell with a file to run.
func runsScriptFile(words []string) bool {
	prog := words[0]
	switch {
	case prog == "source" || prog == "." || strings.HasSuffix(prog, ".sh"):
		return true
	case !isShell(path.Base(prog)):
		return strings.Contains(prog, "/") && !strings.ContainsAny(prog[:1], "/$~`")
	}
	for _, w := range words[1:] {
		switch {
		case w == "--":
		case strings.HasPrefix(w, "--"):
		case strings.HasPrefix(w, "-"):
			if strings.Contains(w, "c") {
				return false
			}
		default:
			return !strings.HasPrefix(w, "<<") && !strings.Contains(w, ">")
		}
	}
	return false
}

// blankQuoted replaces the text inside single and double quotes with dots,
// which end a variable name: what is left is expanded unquoted. It also
// returns the contents of the command substitutions inside double quotes,
// in which quoting starts afresh.
func blankQuoted(text string) (string, []string) {
	b := []byte(text)
	var inner []string
	for k := 0; k < len(b); k++ {
		switch c := b[k]; c {
		case '\\':
			k++
		case '\'', '"':
			for k++; k < len(b) && b[k] != c; k++ {
				end := k + 1
				if c == '"' {
					switch {
					case b[k] == '\\':
						end = min(k+2, len(b))
					case b[k] == '`':
						end = len(b)
						if n := strings.IndexByte(text[k+1:], '`'); n >= 0 {
							end = k + n + 2
						}
						inner = append(inner, strings.Trim(text[k:end], "`"))
					case b[k] == '$' && k+1 < len(b) && b[k+1] == '(':
						end = substitutionEnd(text, k)
						inner = append(inner, strings.TrimSuffix(text[k+2:end], ")"))
					}
				}
				for ; k < end; k++ {
					b[k] = '.'
				}
				k--
			}
		}
	}
	return string(b), inner
}

// substitutionEnd is the position after the $( … ) that starts at k; the
// end of text when it is not closed. A parenthesis in quotes does not count.
func substitutionEnd(text string, k int) int {
	open := []byte{')'} // the closers of the open parentheses and quotes
	for k += 2; k < len(text); k++ {
		c, top := text[k], open[len(open)-1]
		switch {
		case c == '\\' && top != '\'':
			k++
		case c == top:
			if open = open[:len(open)-1]; len(open) == 0 {
				return k + 1
			}
		case top == '\'':
		case c == '(' && (top == ')' || text[k-1] == '$'):
			open = append(open, ')')
		case top == ')' && (c == '"' || c == '\''):
			open = append(open, c)
		}
	}
	return len(text)
}

// substitutions returns the contents of the outermost $( … ) of text.
func substitutions(text string) []string {
	var out []string
	for k := 0; k+1 < len(text); k++ {
		if text[k] != '$' || text[k+1] != '(' {
			continue
		}
		depth, end := 0, len(text)
		for m := k + 1; m < len(text); m++ {
			switch text[m] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 {
				end = m
				break
			}
		}
		out = append(out, text[k+2:end])
		k = end
	}
	return out
}

// outputFile is the file a command writes its output to: a > or >>
// redirection, curl -o, wget -O or tee; "" when none.
func outputFile(words []string) string {
	prog := path.Base(words[0])
	for k, w := range words {
		next := ""
		if k+1 < len(words) {
			next = words[k+1]
		}
		switch {
		case w == ">" || w == ">>":
			return next
		case strings.HasPrefix(w, ">") && !strings.HasPrefix(w, ">&"):
			return strings.TrimLeft(w, ">")
		case prog == "curl" && (w == "-o" || w == "--output"), prog == "wget" && w == "-O":
			return next
		case prog == "tee" && k == 1:
			return w
		}
	}
	return ""
}

// isShell reports whether program is a POSIX-style shell.
func isShell(program string) bool {
	switch program {
	case "sh", "bash", "dash", "zsh", "ksh":
		return true
	}
	return false
}

// readsCode reports whether program runs code it reads from its
// standard input.
func readsCode(program string) bool {
	switch program {
	case "python", "python3", "node", "ruby", "perl", "php":
		return true
	}
	return false
}
