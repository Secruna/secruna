// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"strings"
)

// The extractors of the shell parser (scan-engine §3.1)
// find the shell text inside container files: package.json script values,
// Makefile and justfile recipe lines, Taskfile commands, Dockerfile RUN
// lines in shell form, devcontainer.json lifecycle commands and compose
// service commands. Every other file is one script. Each script keeps the
// source line of each of its lines.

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
// its value (JSON strings cannot span lines).
func packageScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	j := in
	j.Data = []byte(text)
	tree, diags := JSONC(ctx, j)
	if tree == nil {
		return nil, diags, false
	}
	var out []Script
	for _, m := range tree.Root.Get("scripts").membersOrNil() {
		if m.Value.Kind == KindString {
			out = append(out, NewScript(m.Value.String, m.Value.Start.Line, false))
		}
	}
	return out, diags, true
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
			out = append(out, NewScript(v.String, v.Start.Line, false))
		case KindArray:
			words := make([]string, 0, len(v.Elements))
			for _, e := range v.Elements {
				if e.Kind != KindString {
					return
				}
				words = append(words, shellQuote(e.String))
			}
			out = append(out, NewScript(strings.Join(words, " "), v.Start.Line, false))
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
		for _, m := range v.membersOrNil() {
			add(m.Value)
		}
	}
	return out, diags, true
}

func (n *Node) membersOrNil() []Member {
	if n == nil || n.Kind != KindObject {
		return nil
	}
	return n.Members
}

// makeScripts returns the recipe lines of the rules of a Makefile: lines
// that start with a tab after a rule line, without the @ - + prefixes, with
// backslash continuation lines (one leading tab removed) and $$ as $. Each
// recipe line runs in its own shell. Not handled: .RECIPEPREFIX, .ONESHELL,
// define blocks and recipes after ; on the rule line.
func makeScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	var out []Script
	inRule := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if inRule && strings.HasPrefix(l, "\t") {
			body := []string{strings.TrimLeft(l[1:], "@-+ \t")}
			nums := []int{i + 1}
			for endsEscaped(lines[i], false) && i+1 < len(lines) {
				i++
				body = append(body, strings.TrimPrefix(lines[i], "\t"))
				nums = append(nums, i+1)
			}
			out = append(out, Script{Text: strings.ReplaceAll(strings.Join(body, "\n"), "$$", "$"), Lines: nums})
			continue
		}
		if t := strings.TrimSpace(l); t == "" || t[0] == '#' {
			continue
		}
		inRule = isMakeRule(l)
	}
	return out
}

// isMakeRule reports whether a line is a rule line (targets: prerequisites)
// and not a variable assignment.
func isMakeRule(l string) bool {
	if l[0] == ' ' || l[0] == '\t' {
		return false
	}
	i := strings.IndexByte(l, ':')
	return i > 0 && !strings.ContainsRune(l[:i], '=') && !strings.HasPrefix(strings.TrimLeft(l[i+1:], ":"), "=")
}

// justScripts returns the recipe lines of a justfile: the indented lines
// after a recipe header, without the @ and - prefixes, with backslash
// continuation lines. A shebang recipe is one script when its interpreter
// is a shell and is skipped otherwise.
func justScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	var out []Script
	for i := 0; i < len(lines); i++ {
		if !isJustRecipe(lines[i]) {
			continue
		}
		var body []int // indices of the non-blank body lines
		j := i + 1
		for ; j < len(lines); j++ {
			if l := lines[j]; strings.TrimSpace(l) != "" {
				if l[0] != ' ' && l[0] != '\t' {
					break
				}
				body = append(body, j)
			}
		}
		i = j - 1
		if len(body) == 0 {
			continue
		}
		if first := strings.TrimSpace(lines[body[0]]); strings.HasPrefix(first, "#!") {
			if shellShebang(first) {
				out = append(out, joinLines(lines, body))
			}
			continue
		}
		for k := 0; k < len(body); k++ {
			idx := body[k]
			s := Script{Text: strings.TrimLeft(strings.TrimLeft(lines[idx], " \t"), "@-"), Lines: []int{idx + 1}}
			for endsEscaped(lines[idx], false) && k+1 < len(body) {
				k++
				idx = body[k]
				s.Text += "\n" + strings.TrimLeft(lines[idx], " \t")
				s.Lines = append(s.Lines, idx+1)
			}
			out = append(out, s)
		}
	}
	return out
}

// joinLines returns the lines of the indices as one script, unindented.
func joinLines(lines []string, idx []int) Script {
	s := Script{}
	parts := make([]string, 0, len(idx))
	for _, i := range idx {
		parts = append(parts, strings.TrimLeft(lines[i], " \t"))
		s.Lines = append(s.Lines, i+1)
	}
	s.Text = strings.Join(parts, "\n")
	return s
}

// isJustRecipe reports whether a line is a recipe header: unindented,
// "name params: dependencies", and not a setting, alias, export, import,
// module, attribute, comment or := assignment.
func isJustRecipe(l string) bool {
	if l == "" || strings.ContainsRune(" \t#[", rune(l[0])) {
		return false
	}
	for _, kw := range []string{"set ", "alias ", "export ", "import ", "mod "} {
		if strings.HasPrefix(l, kw) {
			return false
		}
	}
	i := strings.IndexByte(l, ':')
	return i > 0 && !strings.HasPrefix(l[i+1:], "=")
}

// shellShebang reports whether a shebang line names sh, bash, zsh or dash.
func shellShebang(line string) bool {
	f := strings.Fields(strings.TrimPrefix(line, "#!"))
	if len(f) > 1 && programBase(f[0]) == "env" {
		f = f[1:]
	}
	if len(f) == 0 {
		return false
	}
	switch programBase(f[0]) {
	case "sh", "bash", "zsh", "dash":
		return true
	}
	return false
}

// taskScripts returns the commands of a Taskfile: tasks.<name> as a string
// or a list, and its cmd and cmds entries as strings or {cmd: …} maps.
func taskScripts(ctx context.Context, in Input, text string) ([]Script, []Diagnostic, bool) {
	y := in
	y.Data = []byte(text)
	doc, diags := YAML(ctx, y)
	if doc == nil {
		return nil, diags, false
	}
	var out []Script
	add := func(v *YAMLValue) {
		if v != nil && v.Kind == YAMLMap {
			v = v.child("cmd")
		}
		if v != nil && v.Kind == YAMLString {
			out = append(out, yamlScript(v))
		}
	}
	addAll := func(v *YAMLValue) {
		if v == nil || v.Kind != YAMLSeq {
			add(v)
			return
		}
		for _, e := range v.Elems {
			add(e)
		}
	}
	tasks, _ := doc.Lookup("/tasks")
	if tasks == nil || tasks.Kind != YAMLMap {
		return nil, diags, true
	}
	for _, m := range tasks.Members {
		if t := m.Value; t.Kind == YAMLMap {
			add(t.child("cmd"))
			addAll(t.child("cmds"))
		} else {
			addAll(t)
		}
	}
	return out, diags, true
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

// yamlScript returns the script of a YAML string. A literal or folded
// block scalar starts on the next line, one line per line; any
// other scalar is on its own line. Folded scalars are numbered as literal.
func yamlScript(v *YAMLValue) Script {
	if v.blockScalar {
		return NewScript(v.Text, v.Pos.Line+1, true)
	}
	return NewScript(v.Text, v.Pos.Line, false)
}

// dockerScripts returns the RUN instructions in shell form of a Dockerfile:
// the instruction word (any case) and its --flags removed, backslash
// continuation lines kept as shell continuation lines, and blank and comment
// lines inside a continuation dropped. Exec form (RUN [...]) is not shell
// text. Not handled: the escape parser directive and RUN here-documents.
func dockerScripts(text string) []Script {
	lines := strings.Split(text, "\n")
	var out []Script
	for i := 0; i < len(lines); i++ {
		t := strings.TrimLeft(lines[i], " \t")
		if t == "" || t[0] == '#' {
			continue
		}
		parts, nums := []string{t}, []int{i + 1}
		for endsEscaped(parts[len(parts)-1], true) && i+1 < len(lines) {
			i++
			if n := strings.TrimLeft(lines[i], " \t"); n == "" || n[0] == '#' {
				continue
			}
			parts, nums = append(parts, lines[i]), append(nums, i+1)
		}
		kw, rest, _ := strings.Cut(strings.Replace(t, "\t", " ", 1), " ")
		if !strings.EqualFold(kw, "RUN") {
			continue
		}
		rest = strings.TrimLeft(rest, " \t")
		for strings.HasPrefix(rest, "--") {
			_, rest, _ = strings.Cut(rest, " ")
			rest = strings.TrimLeft(rest, " \t")
		}
		if strings.HasPrefix(rest, "[") {
			continue
		}
		parts[0] = rest
		out = append(out, Script{Text: strings.Join(parts, "\n"), Lines: nums})
	}
	return out
}
