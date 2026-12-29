// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// The extractors of the shell parser (scan-engine §3.1)
// find the shell text inside container files: package.json script values,
// Makefile and justfile recipe lines, Taskfile commands, Dockerfile RUN, CMD,
// ENTRYPOINT and HEALTHCHECK lines in shell form, devcontainer.json lifecycle
// commands and compose service commands. Every other file is one script. Each
// script keeps the source line of each of its lines.

// extractScripts returns the scripts of one file chosen by its name, whose
// text has LF line breaks and no BOM. ok is false when a container file
// does not parse; diags then replace the result.
func extractScripts(ctx context.Context, in Input, text string) (scripts []Script, diags []Diagnostic, ok bool) {
	base := in.Path[strings.LastIndexAny(in.Path, `/\`)+1:]
	lower := strings.ToLower(base)
	switch {
	case base == "package.json":
		return packageScripts(ctx, in, text)
	case base == devcontainerFile:
		return devcontainerScripts(ctx, in, text)
	case isComposeFile(lower):
		return composeScripts(ctx, in, text)
	case lower == "makefile" || base == "GNUmakefile" || strings.HasSuffix(lower, ".mk"):
		return makeScripts(text), nil, true
	case lower == "justfile" || lower == ".justfile" || strings.HasSuffix(lower, ".just"):
		return justScripts(text), nil, true
	case strings.HasPrefix(lower, "taskfile.") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")):
		return taskScripts(ctx, in, text)
	case lower == "dockerfile" || lower == "containerfile" || strings.HasPrefix(lower, "dockerfile.") ||
		strings.HasSuffix(lower, ".dockerfile"):
		return dockerScripts(text), nil, true
	default:
		s := NewScript(text, 1, true)
		s.POSIX = base == ".profile"
		return []Script{s}, nil, true
	}
}

// endsEscaped reports whether s ends in an odd number of backslashes, after
// trailing blanks when blanks is set.
func endsEscaped(s string, blanks bool) bool {
	if blanks {
		s = strings.TrimRight(s, " \t")
	}
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}

// packageScripts returns the string values of /scripts, each on the line of
// its value. Of two scripts with one name the last is the one that runs.
func packageScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	j := in
	j.Data = []byte(text)
	tree, diags := JSONC(ctx, j)
	if tree == nil {
		return nil, diags, false
	}
	var out []Script
	for _, m := range tree.Root.Get("scripts").lastMembers() {
		if m.Value.Kind == KindString {
			out = append(out, stringScript(m.Value))
		}
	}
	return out, diags, true
}

// stringScript returns the script of a JSON string, which cannot span lines.
func stringScript(v *Node) Script {
	s := NewScript(v.String, v.Start.Line, false)
	s.truncated = v.Truncated
	return s
}

// devcontainerFile is the base name of a dev-container definition.
const devcontainerFile = "devcontainer.json"

// devcontainerScripts returns the lifecycle commands of a devcontainer.json:
// a string is shell text, a list is a program and its arguments, and an
// object holds commands of either form that run in parallel. A list with an
// element that is not a string is no command.
func devcontainerScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	j := in
	j.Data = []byte(text)
	tree, diags := JSONC(ctx, j)
	if tree == nil {
		return nil, diags, false
	}
	var out []Script
	add := func(v *Node) {
		switch v.Kind {
		case KindString:
			out = append(out, stringScript(v))
		case KindArray:
			words, truncated := make([]string, 0, len(v.Elements)), false
			for _, e := range v.Elements {
				if e.Kind != KindString {
					return
				}
				words = append(words, shellQuote(e.String))
				truncated = truncated || e.Truncated
			}
			s := NewScript(strings.Join(words, " "), v.Start.Line, false)
			s.truncated = truncated
			out = append(out, s)
		case KindNull, KindBool, KindNumber, KindObject:
		}
	}
	for _, k := range []string{
		"initializeCommand", "onCreateCommand", "updateContentCommand",
		"postCreateCommand", "postStartCommand", "postAttachCommand",
	} {
		v := tree.Root.Get(k)
		if v == nil {
			continue
		}
		add(v)
		for _, m := range v.lastMembers() {
			add(m.Value)
		}
	}
	return out, diags, true
}

// lastMembers returns the members of an object without those that a later
// member of the same name replaces, or nil when n is no object.
func (n *Node) lastMembers() []Member {
	if n == nil || n.Kind != KindObject {
		return nil
	}
	last := make(map[string]int, len(n.Members))
	for i, m := range n.Members {
		last[m.Name] = i
	}
	out := make([]Member, 0, len(last))
	for i, m := range n.Members {
		if last[m.Name] == i {
			out = append(out, m)
		}
	}
	return out
}

// makeScripts returns the recipe lines of the rules of a Makefile: lines that
// start with the recipe prefix (a tab, or that of .RECIPEPREFIX) after a rule
// line, and the text after ; on the rule line, without the @ - + prefixes,
// with backslash continuation lines (one leading prefix removed) and $$ as $.
// Each recipe line runs in its own shell unless .ONESHELL is set. Conditional
// directives do not end a rule. A define block may hold a canned recipe or
// any other text: it is one raw script. Variables are not expanded: they stay
// in the text and are parsed as words (makeText).
func makeScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	oneShell := false
	for _, l := range lines {
		rest, ok := strings.CutPrefix(l, ".ONESHELL")
		oneShell = oneShell || ok && strings.HasPrefix(strings.TrimSpace(rest), ":")
	}
	var out []Script
	var body []string // of the script being collected, on the lines nums
	var nums []int
	flush := func() {
		if len(body) > 0 {
			s := Script{Lines: nums}
			s.Text, s.masked = makeText(strings.Join(body, "\n"))
			out = append(out, s)
		}
		body, nums = nil, nil
	}
	prefix, inRule := "\t", false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		recipe := inRule && strings.HasPrefix(l, prefix)
		t := strings.TrimSpace(l)
		if t == "" && !recipe {
			continue
		}
		first := i
		for endsEscaped(lines[i], false) && i+1 < len(lines) {
			i++
		}
		if recipe {
			body, nums = appendRecipe(body, nums, lines[first:i+1], l[1:], first+1, prefix)
			if !oneShell {
				flush()
			}
			continue
		}
		word := strings.Fields(t)[0]
		switch {
		case t[0] == '#' || makeConditional(word):
			continue
		case makeDefine(t):
			flush()
			end := makeDefineEnd(lines, i+1)
			if s := NewScript(strings.Join(lines[i+1:end], "\n"), i+2, true); strings.TrimSpace(s.Text) != "" {
				s.raw = true
				out = append(out, s)
			}
			i, inRule = end, false
			continue
		case strings.HasPrefix(word, ".RECIPEPREFIX"):
			if _, v, ok := strings.Cut(t, "="); ok {
				if v = strings.TrimSpace(v); v == "" || v[0] == '#' {
					v = "\t"
				}
				prefix, inRule = v[:1], false
				continue
			}
		}
		flush()
		rule := strings.Join(lines[first:i+1], "\n")
		var at int
		if at, inRule = makeRule(rule); at >= 0 {
			first += strings.Count(rule[:at], "\n")
			body, nums = appendRecipe(body, nums, lines[first:i+1], rule[at:], first+1, prefix)
			if !oneShell {
				flush()
			}
		}
	}
	flush()
	return out
}

// appendRecipe appends one recipe line with its continuation lines to a
// script. first is the text of lines[0] that belongs to the recipe, and may
// go on with the lines after it; num is the number of lines[0].
func appendRecipe(body []string, nums []int, lines []string, first string, num int, prefix string) ([]string, []int) {
	first, _, _ = strings.Cut(first, "\n")
	body, nums = append(body, strings.TrimLeft(first, "@-+ \t")), append(nums, num)
	for i, l := range lines[1:] {
		body, nums = append(body, strings.TrimPrefix(l, prefix)), append(nums, num+i+1)
	}
	return body, nums
}

// makeText returns the shell text of a recipe, $$ written as $, and the same
// text with each reference to a make variable replaced by a word of the same
// length, as its value is not known. A recipe that calls the shell function of
// make keeps its bracketed references, so that the commands in them are parsed
// as those of a command substitution; so does the text from a reference
// without an end on.
func makeText(recipe string) (text, masked string) {
	var t, m strings.Builder
	refs := !strings.Contains(recipe, "$(shell") && !strings.Contains(recipe, "${shell")
	for i := 0; i < len(recipe); i++ {
		t.WriteByte(recipe[i])
		if recipe[i] != '$' || i+1 == len(recipe) {
			m.WriteByte(recipe[i])
			continue
		}
		c, end := recipe[i+1], -1
		if refs && (c == '(' || c == '{') {
			end = makeRefEnd(recipe, i+1)
			refs = end >= 0
		}
		switch {
		case c == '$':
			m.WriteByte('$')
			i++
		case end >= 0:
			ref := strings.ReplaceAll(recipe[i:end], "$$", "$")
			t.WriteString(ref[1:])
			for j := 0; j < len(ref); j++ {
				if strings.HasPrefix(ref[j:], "\\\n") {
					m.WriteString("\\\n")
					j++
				} else {
					m.WriteByte('x')
				}
			}
			i = end - 1
		case makeOneCharacter(c):
			t.WriteByte(c)
			m.WriteString("xx")
			i++
		default:
			m.WriteByte('$')
		}
	}
	return t.String(), m.String()
}

// makeOneCharacter reports whether $ and c are a reference to a make variable
// whose name is one letter or digit, or to an automatic variable.
func makeOneCharacter(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || strings.IndexByte("@%<?^+*|_", c) >= 0
}

// makeRefEnd returns the offset after the bracket that closes the one at
// s[i], or -1. As in make, brackets of the other kind do not count, and a
// reference goes on over a line break only after a backslash.
func makeRefEnd(s string, i int) int {
	opening, closing := s[i], byte(')')
	if opening == '{' {
		closing = '}'
	}
	for depth := 0; i < len(s); i++ {
		switch s[i] {
		case opening:
			depth++
		case closing:
			if depth--; depth == 0 {
				return i + 1
			}
		case '\n':
			if !endsEscaped(s[:i], false) {
				return -1
			}
		}
	}
	return -1
}

func makeConditional(word string) bool {
	switch word {
	case "ifeq", "ifneq", "ifdef", "ifndef", "else", "endif":
		return true
	}
	return false
}

// makeDefine reports whether a line starts a define block.
func makeDefine(l string) bool {
	for _, w := range strings.Fields(l) {
		switch w {
		case "override", "export", "private":
		default:
			return w == "define"
		}
	}
	return false
}

// makeDefineEnd returns the index of the endef line of the define block whose
// body starts at line i, or len(lines).
func makeDefineEnd(lines []string, i int) int {
	for depth := 1; i < len(lines); i++ {
		if makeDefine(lines[i]) {
			depth++
		} else if f := strings.Fields(lines[i]); len(f) > 0 && f[0] == "endef" {
			if depth--; depth == 0 {
				break
			}
		}
	}
	return i
}

// makeRule reports whether a line is a rule line (targets: prerequisites) and
// not a variable assignment, and returns the offset of the recipe after its ;
// or -1. A line that starts with a variable reference and is no assignment may
// expand to a rule line, so it counts as one.
func makeRule(l string) (recipe int, ok bool) {
	i := makeIndex(l, ":=#")
	if (i < 0 || l[i] == '#') && strings.HasPrefix(strings.TrimLeft(l, " \t"), "$") {
		return -1, true
	}
	if i <= 0 || l[i] != ':' {
		return -1, false
	}
	rest := strings.TrimLeft(l[i:], ":")
	if strings.HasPrefix(rest, "=") {
		return -1, false
	}
	// An = before the ; is that of a target-specific variable.
	if j := makeIndex(rest, ";=#"); j >= 0 && rest[j] == ';' {
		return len(l) - len(rest) + j + 1, true
	}
	return -1, true
}

// makeIndex returns the index of the first byte of s in set that is outside
// variable references and not escaped by a backslash, or -1.
func makeIndex(s, set string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && depth == 0 && i+1 < len(s) && (s[i+1] == '\\' || strings.IndexByte(set, s[i+1]) >= 0):
			i++
		case c == '$' && i+1 < len(s):
			if i++; s[i] == '(' || s[i] == '{' {
				depth++
			}
		case depth > 0 && (c == '(' || c == '{'):
			depth++
		case depth > 0 && (c == ')' || c == '}'):
			depth--
		case depth == 0 && strings.IndexByte(set, c) >= 0:
			return i
		}
	}
	return -1
}

// justPatterns match the settings that name an interpreter, whose list may
// span lines, and the script attribute with its optional interpreter. They are
// compiled on first use.
var justPatterns = sync.OnceValues(func() (setting, script *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`(?m)^set[ \t]+(shell|script-interpreter)\s*:=\s*\[([^\]]*)\]`),
		regexp.MustCompile(`(?:^\[|,)\s*script\s*(?:[(:]([^)\]]*))?[)\],]`)
})

// justWords returns the words of a list of quoted strings.
func justWords(list string) []string {
	return strings.Fields(strings.NewReplacer(`"`, " ", `'`, " ", ",", " ").Replace(list))
}

// justScripts returns the recipe lines of a justfile: the indented lines
// after a recipe header, which may have continuation lines itself, without the
// @ and - prefixes, with backslash continuation lines. A shebang or [script] recipe is one script when its
// interpreter is a shell and is skipped otherwise. When set shell names
// another program, each recipe is one raw script.
func justScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	settingForm, scriptForm := justPatterns()
	shell, interpreter := true, true
	for _, m := range settingForm.FindAllStringSubmatch(text, -1) {
		if isShell := shellName(runProgram(justWords(m[2]))); m[1] == "shell" {
			shell = isShell
		} else {
			interpreter = isShell
		}
	}
	var out []Script
	add := func(s Script) {
		s.templated = true
		out = append(out, s)
	}
	script, scriptShell := false, false // the script attribute before a header
	for i := 0; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "[") {
			if m := scriptForm.FindStringSubmatch(lines[i]); m != nil {
				script, scriptShell = true, interpreter
				if words := justWords(m[1]); len(words) > 0 {
					scriptShell = shellName(runProgram(words))
				}
			}
			continue
		}
		if lines[i] == "" || lines[i][0] == ' ' || lines[i][0] == '\t' {
			continue
		}
		// A line with a # ends here: its backslash may be that of a comment.
		header := i
		for endsEscaped(lines[i], false) && i+1 < len(lines) && !strings.Contains(lines[i], "#") {
			i++
		}
		if !isJustRecipe(strings.Join(lines[header:i+1], " ")) {
			continue
		}
		start := i + 1
		for i+1 < len(lines) && (strings.TrimSpace(lines[i+1]) == "" || lines[i+1][0] == ' ' || lines[i+1][0] == '\t') {
			i++
		}
		for start <= i && strings.TrimSpace(lines[start]) == "" {
			start++
		}
		isScript := script
		script = false
		if start > i {
			continue
		}
		if first := strings.TrimSpace(lines[start]); !isScript && strings.HasPrefix(first, "#!") {
			isScript, scriptShell = true, shellShebang(first)
		}
		if isScript || !shell {
			if s := joinLines(lines, start, i+1); !isScript || scriptShell {
				s.raw = !isScript
				add(s)
			}
			continue
		}
		for k := start; k <= i; k++ {
			if strings.TrimSpace(lines[k]) == "" {
				continue
			}
			// A blank line ends a continued line.
			first := k
			for k < i && endsEscaped(lines[k], false) {
				k++
			}
			s := joinLines(lines, first, k+1)
			s.Text = strings.TrimLeft(s.Text, "@-")
			add(s)
		}
	}
	return out
}

// joinLines returns lines[from:to] as one script, unindented.
func joinLines(lines []string, from, to int) Script {
	s := Script{}
	parts := make([]string, 0, max(0, to-from))
	for i := from; i < to; i++ {
		parts = append(parts, strings.TrimLeft(lines[i], " \t"))
		s.Lines = append(s.Lines, i+1)
	}
	s.Text = strings.Join(parts, "\n")
	return s
}

// isJustRecipe reports whether a line is a recipe header: unindented,
// "name params: dependencies", and not an attribute, a comment or a := setting,
// alias, export or assignment. The name may be a keyword of just.
func isJustRecipe(l string) bool {
	if l == "" || strings.ContainsRune(" \t#[", rune(l[0])) {
		return false
	}
	i := justColon(l)
	return i > 0 && !strings.HasPrefix(l[i+1:], "=")
}

// justColon returns the index of the first colon of a line that is outside a
// string or a backtick command, or that of the first colon when all are
// inside, or -1. Only a double-quoted string has backslash escapes.
func justColon(l string) int {
	quote := byte(0)
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case quote == '"' && c == '\\':
			i++
		case c == quote:
			quote = 0
		case quote != 0:
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == ':':
			return i
		}
	}
	return strings.IndexByte(l, ':')
}

// shellShebang reports whether a shebang line names a shell.
func shellShebang(line string) bool {
	return shellName(runProgram(strings.Fields(strings.TrimPrefix(line, "#!"))))
}

// shellName reports whether a program is a shell whose text is parsed.
func shellName(program string) bool {
	switch strings.TrimSuffix(program, ".exe") {
	case "sh", "bash", "zsh", "dash", "ash", "ksh":
		return true
	}
	return false
}

// taskScripts returns the commands of a Taskfile: tasks.<name> as a string
// or a list, and its cmd, cmds, preconditions and status entries as strings or
// {cmd: …}, {defer: …} and {sh: …} maps, and the {sh: …} variables of vars and
// env at the top level, in a task, and in an entry of cmds, deps and includes.
// A scalar that several aliases reach is one script. The tasks named by deps,
// task: and defer: {task: …} are read where they are defined; platforms is
// ignored. Not handled: the files named by includes, which are read only when
// they are named as a Taskfile.
func taskScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	y := in
	y.Data = []byte(text)
	doc, diags := YAML(ctx, y)
	if doc == nil {
		return nil, diags, false
	}
	if strings.ContainsAny(text, yamlOnlyBreaks) {
		newYAMLLines(text).correct(doc, diags)
	}
	src := newYAMLSource(text)
	var out []Script
	seen := map[YAMLPos]bool{}
	add := func(v *YAMLValue) {
		if v != nil && v.Kind == YAMLMap {
			v = cmp.Or(v.child("cmd"), v.child("defer"), v.child("sh"))
		}
		if v != nil && v.Kind == YAMLString && !seen[v.Pos] {
			seen[v.Pos] = true
			s := src.script(v)
			s.templated = true
			out = append(out, s)
		}
	}
	addVars := func(vars *YAMLValue) {
		for _, m := range vars.mapMembers() {
			if m.Value.Kind == YAMLMap {
				add(m.Value.child("sh"))
			}
		}
	}
	// addCall adds the variables that a call of a task or an include passes on.
	addCall := func(call *YAMLValue) {
		for _, f := range call.mapMembers() {
			switch f.Name {
			case "vars":
				addVars(f.Value)
			case "defer":
				addVars(yamlPath(f.Value, "vars"))
			}
		}
	}
	addAll := func(v *YAMLValue) {
		entries := []*YAMLValue{v}
		if v != nil && v.Kind == YAMLSeq {
			entries = v.Elems
		}
		for _, e := range entries {
			add(e)
			addCall(e)
		}
	}
	addTask := func(task *YAMLValue) {
		if task.Kind != YAMLMap {
			addAll(task)
		}
		for _, f := range task.mapMembers() {
			switch f.Name {
			case "cmd", "cmds", "preconditions", "status":
				addAll(f.Value)
			case "vars", "env":
				addVars(f.Value)
			case "deps":
				if f.Value.Kind == YAMLSeq {
					for _, e := range f.Value.Elems {
						addCall(e)
					}
				}
			}
		}
	}
	for _, f := range doc.Root.mapMembers() {
		switch f.Name {
		case "vars", "env":
			addVars(f.Value)
		case "includes":
			for _, m := range f.Value.mapMembers() {
				addCall(m.Value)
			}
		case "tasks":
			for _, m := range f.Value.mapMembers() {
				addTask(m.Value)
			}
		}
	}
	return out, diags, true
}

// mapMembers returns the members of a mapping, or nil when v is none.
func (v *YAMLValue) mapMembers() []YAMLMember {
	if v == nil || v.Kind != YAMLMap {
		return nil
	}
	return v.Members
}

// isComposeFile reports whether a lower-case base name is one of the compose
// files of scan-engine §2.2.6.
func isComposeFile(lower string) bool {
	stem, ok := strings.CutSuffix(lower, ".yml")
	if !ok {
		stem, ok = strings.CutSuffix(lower, ".yaml")
	}
	return ok && (stem == "compose" || strings.HasPrefix(stem, "docker-compose"))
}

// composeScripts returns the entrypoint and the command of every service of a
// compose file. The container runs them as one argument list, but an
// entrypoint is often a wrapper that runs the command: they are two commands,
// joined only when one cannot stand alone (the command starts with a flag, or
// the entrypoint ends in one, as sh -c). Not handled: healthcheck, post_start,
// pre_stop and a service that extends another.
func composeScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	y := in
	y.Data = []byte(text)
	doc, diags := YAML(ctx, y)
	if doc == nil {
		return nil, diags, false
	}
	services, _ := doc.Lookup("/services")
	if services == nil || services.Kind != YAMLMap {
		return nil, diags, true
	}
	var out []Script
	for _, m := range services.Members {
		if m.Value.Kind != YAMLMap {
			continue
		}
		entry, hasEntry := composeCommand(m.Value.child("entrypoint"))
		cmd, hasCmd := composeCommand(m.Value.child("command"))
		if hasEntry && hasCmd {
			f := strings.Fields(entry.Text)
			if strings.HasPrefix(cmd.Text, "-") || strings.HasPrefix(f[len(f)-1], "-") {
				entry.Text += " " + cmd.Text
				entry.Lines = append(entry.Lines, cmd.Lines[1:]...)
				hasCmd = false
			}
		}
		if hasEntry {
			out = append(out, entry)
		}
		if hasCmd {
			out = append(out, cmd)
		}
	}
	return out, diags, true
}

// composeCommand returns the script of a compose command: a string that is
// split into words, or a list of words. $$ is $. ok is false when v holds no
// word.
func composeCommand(v *YAMLValue) (s Script, ok bool) {
	if v == nil {
		return Script{}, false
	}
	text, first := "", v.Pos.Line
	switch v.Kind {
	case YAMLString:
		text = joinWordLines(strings.TrimSpace(normalizeEOL(v.Text)))
		if v.blockScalar {
			first++
		}
	case YAMLSeq:
		words := make([]string, 0, len(v.Elems))
		for _, e := range v.Elems {
			if e.Kind != YAMLMap && e.Kind != YAMLSeq {
				words = append(words, shellQuote(e.Text))
			}
		}
		text = strings.Join(words, " ")
	case YAMLMap, YAMLInt, YAMLFloat, YAMLBool, YAMLNull, YAMLOther:
	}
	if text == "" {
		return Script{}, false
	}
	return NewScript(strings.ReplaceAll(text, "$$", "$"), first, v.blockScalar), true
}

// joinWordLines escapes the line breaks of s outside quotes, which separate
// words of one command and do not end it.
func joinWordLines(s string) string {
	var b strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case c == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '\n':
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

// dockerDirectives match a parser directive, and one that makes the backtick
// the escape character. They are compiled on first use.
var dockerDirectives = sync.OnceValues(func() (directive, backtick *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`^#\s*[A-Za-z]+\s*=`),
		regexp.MustCompile("^#\\s*(?i:escape)\\s*=\\s*`\\s*$")
})

// dockerDocPatterns match a word that opens a here-document, and the leading
// tabs that <<- removes. They are compiled on first use.
var dockerDocPatterns = sync.OnceValues(func() (opener, tabs *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`^[0-9]*<<(-?)([^<]+)$`), regexp.MustCompile(`(?m)^\t+`)
})

// dockerScripts returns the RUN, CMD, ENTRYPOINT and HEALTHCHECK CMD
// instructions of a Dockerfile, also those of ONBUILD: shell form, a shell with
// -c in exec form ([...]), and the body of a here-document that is the whole RUN
// command. The instruction word (any case) and the --flags of RUN and
// HEALTHCHECK are removed, continuation lines are kept as shell continuation
// lines whatever the escape parser directive says, and blank and comment lines
// inside a continuation are dropped. The bodies of the here-documents of a file
// instruction are skipped; one that does not end makes the rest of the file a
// raw script. After a SHELL that does not name a known shell, the shell form is
// raw until the next SHELL or FROM, and in each stage that starts from this
// one. Not handled: a SHELL inherited from an image, also by its ONBUILD. Other
// programs in exec form are not shell text.
func dockerScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	directive, backtick := dockerDirectives()
	escape := `\`
	for _, l := range lines {
		if !directive.MatchString(l) {
			break
		}
		if backtick.MatchString(l) {
			escape = "`"
		}
	}
	var out []Script
	otherShell, stage := false, ""
	stages := map[string]bool{} // otherShell at the end of each named stage
	for i := 0; i < len(lines); i++ {
		if t := strings.TrimLeft(lines[i], " \t"); t == "" || t[0] == '#' {
			continue
		}
		part, more := dockerLine(lines[i], escape)
		parts, nums := []string{part}, []int{i + 1}
		for more && i+1 < len(lines) {
			i++
			if n := strings.TrimLeft(lines[i], " \t"); n == "" || n[0] == '#' {
				continue
			}
			part, more = dockerLine(lines[i], escape)
			parts, nums = append(parts, part), append(nums, i+1)
		}
		s := Script{Text: strings.Join(parts, "\n"), Lines: nums}
		word := s.cutWord()
		switch word {
		case "FROM":
			var from string
			from, stage = dockerFrom(s.Text)
			otherShell = stages[from]
			stages[stage] = stage != "" && otherShell
		case "SHELL":
			var args []string
			err := json.Unmarshal([]byte(strings.ReplaceAll(s.Text, "\\\n", "")), &args)
			otherShell = err != nil || !shellName(runProgram(args))
			stages[stage] = stage != "" && otherShell
		case "ONBUILD":
			word = s.cutWord()
		}
		if word == "HEALTHCHECK" {
			for strings.HasPrefix(s.Text, "--") {
				s.cutWord()
			}
			if word = s.cutWord(); word != "CMD" {
				continue
			}
		}
		starts := word == "CMD" || word == "ENTRYPOINT" // what the container runs
		if word != "RUN" && word != "COPY" && word != "ADD" && !starts {
			continue
		}
		for !starts && strings.HasPrefix(s.Text, "--") {
			s.cutWord()
		}
		if arg, ok := dockerExec(s); ok {
			if arg != nil && (word == "RUN" || starts) {
				out = append(out, *arg)
			}
			continue
		}
		s.raw = otherShell && strings.TrimSpace(s.Text) != ""
		if starts {
			out = append(out, s)
			continue
		}
		docs, words := dockerHeredocs(s.Text)
		start, bodyEnd, ended := i+1, i+1, true
		for _, d := range docs {
			for bodyEnd = i + 1; bodyEnd < len(lines) && !d.ends(lines[bodyEnd]); {
				bodyEnd++
			}
			ended = bodyEnd < len(lines)
			i = min(bodyEnd, len(lines)-1)
		}
		switch {
		case word != "RUN":
			if body := joinLines(lines, start, len(lines)); !ended && strings.TrimSpace(body.Text) != "" {
				body.raw = true
				out = append(out, body)
			}
			continue
		case len(docs) == 1 && words == 1:
			s = NewScript(strings.Join(lines[start:bodyEnd], "\n"), start+1, true)
			if docs[0].tabs {
				_, tabs := dockerDocPatterns()
				s.Text = tabs.ReplaceAllString(s.Text, "")
			}
			first, _, _ := strings.Cut(s.Text, "\n")
			shebang := strings.HasPrefix(first, "#!")
			if shebang && !shellShebang(first) {
				continue
			}
			s.raw = otherShell && !shebang && strings.TrimSpace(s.Text) != ""
		case len(docs) > 0:
			for n := start; n <= i; n++ {
				s.Lines = append(s.Lines, n+1)
			}
			s.Text = strings.Join(append([]string{s.Text}, lines[start:i+1]...), "\n")
		}
		out = append(out, s)
	}
	return out
}

// dockerFrom returns the image or stage that the arguments of a FROM name, and
// the name of the stage or "", in lower case: stage names have no case.
func dockerFrom(args string) (from, stage string) {
	words := strings.Fields(strings.ToLower(strings.ReplaceAll(args, "\\\n", " ")))
	for len(words) > 0 && strings.HasPrefix(words[0], "--") {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", ""
	}
	if len(words) == 3 && words[1] == "as" {
		stage = words[2]
	}
	return words[0], stage
}

// dockerLine returns a line of an instruction, its continuation character
// written as a backslash at the end, and whether it has one.
func dockerLine(l, escape string) (string, bool) {
	t := strings.TrimRight(l, " \t")
	continued := endsEscaped(l, true)
	if escape != `\` {
		continued = (len(t)-len(strings.TrimRight(t, escape)))%2 == 1
	}
	if !continued {
		return l, false
	}
	return t[:len(t)-1] + `\`, true
}

// cutWord removes the first word of a Dockerfile instruction with the blanks
// and continuations around it and returns it in upper case.
func (s *Script) cutWord() string {
	skip := func() {
		for {
			t := strings.TrimLeft(s.Text, " \t")
			rest, ok := strings.CutPrefix(t, "\\\n")
			if !ok {
				s.Text = t
				return
			}
			s.Text, s.Lines = rest, s.Lines[1:]
		}
	}
	skip()
	n := 0
	for n < len(s.Text) && !strings.ContainsRune(" \t\n", rune(s.Text[n])) && !strings.HasPrefix(s.Text[n:], "\\\n") {
		n++
	}
	word := strings.ToUpper(s.Text[:n])
	s.Text = s.Text[n:]
	skip()
	return word
}

// dockerExec reports whether an instruction is in exec form, a JSON array of
// strings, and returns the script when the array runs a shell with -c. Text
// that only starts with [ is shell form, for example a test command.
func dockerExec(s Script) (arg *Script, ok bool) {
	if !strings.HasPrefix(s.Text, "[") {
		return nil, false
	}
	var text strings.Builder
	var ends []int // offset in text where each line ends
	for _, l := range strings.Split(s.Text, "\\\n") {
		text.WriteString(l)
		ends = append(ends, text.Len())
	}
	var args []string
	dec := json.NewDecoder(strings.NewReader(text.String()))
	if dec.Decode(&args) != nil || strings.TrimSpace(text.String()[dec.InputOffset():]) != "" {
		return nil, false
	}
	n := shellArg(args)
	if n < 0 {
		return nil, true
	}
	// Find the line of the argument: tokens are [ and the n arguments before.
	dec = json.NewDecoder(strings.NewReader(text.String()))
	for range n + 1 {
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
	}
	off := int(dec.InputOffset())
	off += strings.IndexByte(text.String()[off:], '"')
	line := 0
	for line < len(ends)-1 && off >= ends[line] {
		line++
	}
	script := NewScript(args[n], s.Lines[line], false)
	return &script, true
}

// shellArg returns the index of the script in the arguments of a shell with
// -c, or -1.
func shellArg(args []string) int {
	if !shellName(runProgram(args)) {
		return -1
	}
	command := false
	for i := envWords(args) + 1; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--"):
		case a != "" && (a[0] == '-' || a[0] == '+'):
			command = command || a[0] == '-' && strings.Contains(a, "c")
			if strings.HasSuffix(a, "o") || strings.HasSuffix(a, "O") {
				i++ // the option name
			}
		case command:
			return i
		default:
			return -1
		}
	}
	return -1
}

// dockerDoc is a here-document of an instruction.
type dockerDoc struct {
	name string
	tabs bool // <<-: leading tabs are removed
}

func (d dockerDoc) ends(l string) bool {
	if d.tabs {
		l = strings.TrimLeft(l, "\t")
	}
	return l == d.name
}

// dockerHeredocs returns the here-documents that the words of an instruction
// open, and the number of its words. A quoted << opens none.
func dockerHeredocs(text string) (docs []dockerDoc, words int) {
	opener, _ := dockerDocPatterns()
	text = strings.ReplaceAll(text, "\\\n", " ")
	for {
		text = strings.TrimLeft(text, " \t\n")
		if text == "" {
			return docs, words
		}
		n, quote := 0, byte(0)
		for ; n < len(text) && (quote != 0 || strings.IndexByte(" \t\n", text[n]) < 0); n++ {
			switch c := text[n]; {
			case c == '\\' && quote != '\'':
				n++
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case c == quote:
				quote = 0
			}
		}
		n = min(n, len(text))
		words++
		if m := opener.FindStringSubmatch(text[:n]); m != nil {
			name := strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(m[2])
			docs = append(docs, dockerDoc{name: name, tabs: m[1] != ""})
		}
		text = text[n:]
	}
}
