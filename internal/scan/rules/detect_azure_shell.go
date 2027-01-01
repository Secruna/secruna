// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// azureShellPatterns read PowerShell and cmd text.
type azureShellPatterns struct{ callOperator, windowsPath, blockWord, variablePath *regexp.Regexp }

// azurePythonPatterns read the requirements of Python installers.
type azurePythonPatterns struct{ spec, separator, commitURL *regexp.Regexp }

// azureShellForms are compiled on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var azureShellForms = sync.OnceValues(func() (*azureShellPatterns, *azurePythonPatterns) { //nolint:gochecknoglobals // immutable, compiled once
	return &azureShellPatterns{
		callOperator: regexp.MustCompile(`(?m)^[ \t]*&[ \t]+`),
		windowsPath:  regexp.MustCompile(`(?i)\\[\w.-]+\.(?:exe|cmd|bat|ps1)\b`),
		blockWord:    regexp.MustCompile(`\{$|^\}|^\{\w`),
		variablePath: regexp.MustCompile(`\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(?:/[\w.-]+)+`),
	}, &azurePythonPatterns{
		spec:      regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)`),
		separator: regexp.MustCompile(`[-_.]+`),
		commitURL: regexp.MustCompile(`@[0-9a-fA-F]{40}(?:#.*)?$`),
	}
})

// azureStepShell reports whether PowerShell runs the script of a step; ok is
// false when the step does not say which shell does.
func azureStepShell(kind, task string, scriptType model.Value) (yes, ok bool) {
	if task != "AzureCLI@2" {
		return kind == "pwsh" || kind == "powershell" || task == "PowerShell@2", true
	}
	s, _ := scriptType.Str()
	switch strings.ToLower(s) {
	case "ps", "pscore":
		return true, true
	case "bash", "batch":
		return false, true
	}
	return false, scriptType.Kind() == model.KindNull
}

// azureShellText rewrites the line continuations, call operators and path
// separators of PowerShell and cmd to what the POSIX classifier reads. ok is
// false for PowerShell quoting and comments that it would read differently.
func azureShellText(s string, powershell bool) (text string, ok bool) {
	forms, _ := azureShellForms()
	if !powershell {
		if forms.windowsPath.MatchString(s) {
			s = strings.ReplaceAll(s, `\`, "/")
		}
		return strings.ReplaceAll(s, "^\n", " "), true
	}
	s = strings.ReplaceAll(s, "`\n", " ")
	for _, syntax := range []string{"`", "<#", "@'\n", "@\"\n"} {
		if strings.Contains(s, syntax) {
			return "", false
		}
	}
	return forms.callOperator.ReplaceAllString(strings.ReplaceAll(s, `\`, "/"), ""), true
}

// azureNamePrograms gives a dynamic program of segs, the segments of the POSIX
// script text, the name that its word ends in when a variable supplies only
// the directory: "$DIR/scan" runs a program named scan, as ./scan does.
func azureNamePrograms(text string, segs []classify.SegmentFacts) {
	if !slices.ContainsFunc(segs, func(s classify.SegmentFacts) bool { return s.Program == classify.ProgramDynamic }) {
		return
	}
	effs, err := classify.Unwrap(text)
	if err != nil {
		return
	}
	// The facts list the commands of a shell body after the command itself.
	var words []string
	var flatten func([]classify.Effective)
	flatten = func(effs []classify.Effective) {
		for _, e := range effs {
			words = append(words, e.Word)
			flatten(e.Inner)
		}
	}
	flatten(effs)
	if len(words) != len(segs) {
		return
	}
	quoted := azureQuotedPaths(text)
	for k, s := range segs {
		if s.Program == classify.ProgramDynamic && quoted[words[k]] {
			if name := path.Base(words[k]); azurePlainProgram(name, s.Args) {
				segs[k].Program = name
			}
		}
	}
}

// azureQuotedPaths returns the paths $NAME/… that stand in text only as a whole
// word in double quotes. The shell splits an unquoted one, so that the value
// of the variable can name another program.
func azureQuotedPaths(text string) map[string]bool {
	forms, _ := azureShellForms()
	at := func(i int, set string) bool {
		return i < 0 || i >= len(text) || strings.IndexByte(set, text[i]) >= 0
	}
	open := map[string]int{} // occurrences in any spelling less the quoted ones
	for _, p := range forms.variablePath.FindAllString(strings.NewReplacer("\\\n", "", `\`, "", `"`, "", "'", "").Replace(text), -1) {
		open[p]++
	}
	out := map[string]bool{}
	for _, m := range forms.variablePath.FindAllStringIndex(text, -1) {
		start, end := m[0]-1, m[1]
		if start < 0 || end >= len(text) || text[start] != '"' || text[end] != '"' ||
			!at(start-1, " \t\n;|&(`") || !at(end+1, " \t\n;|&)`") {
			continue
		}
		p := text[m[0]:m[1]]
		open[p]--
		out[p] = open[p] == 0
	}
	return out
}

// azurePlainProgram reports whether the program name does not run its
// arguments as a command, as a shell, an interpreter, env or find would.
func azurePlainProgram(name string, args []string) bool {
	line := "/usr/bin/" + name
	for _, a := range args {
		line += " '" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	effs, err := classify.Unwrap(line)
	return err == nil && len(effs) == 1 && effs[0].Program == name && effs[0].Form == classify.FormPlain &&
		len(effs[0].Wrappers) == 0 && len(effs[0].Inner) == 0
}

// azureCommand returns the words of a command with the program under its plain
// name. ok is false when the command runs code that is not in its words, such
// as a script file, or holds a PowerShell block. bodyRead tells that the
// commands of the shell body in seg are segments of their own.
func azureCommand(seg classify.SegmentFacts, bodyRead, powershell bool, clis []agentCLI) (words []string, ok bool) {
	words = append([]string{seg.Program}, seg.Args...)
	if strings.EqualFold(words[0], "call") && len(words) > 1 {
		words = words[1:]
		words[0] = path.Base(words[0])
	}
	name := strings.ToLower(words[0])
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	switch ext {
	case ".exe":
		words[0] = stem
	case ".cmd", ".bat", ".ps1":
		// npm installs a CLI as such a file. The name agent is too common.
		if stem == "agent" || (!slices.Contains([]string{"npm", "pnpm", "yarn"}, stem) &&
			!slices.ContainsFunc(clis, func(c agentCLI) bool { return c.program == stem })) {
			return words, false
		}
		words[0] = stem
	default:
		if powershell && name != classify.ProgramDynamic {
			words[0] = name
		}
	}
	args := words[1:]
	switch strings.ToLower(words[0]) {
	case "irm", "iwr", "invoke-restmethod", "invoke-webrequest":
		words[0] = "curl"
	case "iex", "invoke-expression":
		words[0] = "bash"
		return words, len(args) == 0
	case "start", "saps", "start-process":
		return words, false
	case "pwsh", "powershell", "cmd":
		return words, len(args) == 0
	case ".", "source":
		return words, false
	}
	forms, _ := azureShellForms()
	if azureCallsScript(seg, bodyRead) || (powershell && slices.ContainsFunc(words, forms.blockWord.MatchString)) {
		return words, false
	}
	// A splatted variable holds arguments that the call does not show.
	splat := powershell && slices.ContainsFunc(args, func(a string) bool { return len(a) > 1 && a[0] == '@' && !strings.Contains(a, "/") })
	return words, !splat
}

// azureCallsScript reports whether a command runs a script file or text that
// an expansion supplies.
func azureCallsScript(seg classify.SegmentFacts, bodyRead bool) bool {
	hidden := func(s string) bool { return strings.HasSuffix(s, ".sh") || strings.Contains(s, "$") }
	if seg.Program == classify.ProgramDynamic || strings.HasSuffix(seg.Program, ".sh") {
		return true
	}
	return !bodyRead && slices.Contains([]string{"sh", "bash", "dash", "zsh", "ksh"}, seg.Program) &&
		(hidden(seg.InlineCode) || slices.ContainsFunc(seg.Args, hidden))
}

// azureBypassOf is bypassOf for the spellings that the shared list does not
// hold: the Cursor CLI under its name agent, and a quoted codex override.
func azureBypassOf(words []string, clis []agentCLI) string {
	words = slices.Clone(words)
	switch words[0] {
	case "agent":
		if agentOf(words, clis) == "" {
			return "" // another program of that name; the shared table also holds agent
		}
		words[0] = "cursor-agent"
	case "codex":
		for i, w := range words {
			words[i] = strings.ReplaceAll(w, `"`, "")
		}
	}
	return bypassOf(words, cliBypasses())
}

// azureDownload returns the download whose output command k of a line runs:
// an earlier stage of its pipeline or a process substitution.
func azureDownload(l agentLine, k int) []string {
	download := func(words []string) bool {
		return len(words) > 0 && slices.Contains([]string{"curl", "wget"}, path.Base(words[0]))
	}
	for j := k; j > 0 && l.cmds[j].piped; j-- {
		if download(l.words[j-1]) {
			return l.words[j-1]
		}
	}
	for _, a := range l.words[k][1:] {
		if inner, ok := strings.CutPrefix(a, "<("); ok {
			if words := strings.Fields(strings.TrimSuffix(inner, ")")); download(words) {
				return words
			}
		}
	}
	return nil
}

// azureInstalls retains the shared package list and rewrites the version
// grammar of each installer to the plain form that the shared check reads:
// only an exact version stays.
func azureInstalls(words, prev []string) []string {
	words = slices.Clone(words)
	rewrite := func(f func(string) string) {
		for i, w := range words[1:] {
			words[i+1] = f(w)
		}
	}
	switch words[0] {
	case "npm", "pnpm", "yarn", "bun":
		rewrite(azureNpmSpec)
	case "pip", "pip3", "pipx", "uv":
		rewrite(azurePythonSpec)
	case "sh", "bash", "zsh":
		// The arguments of the install script follow -s.
		if i := slices.Index(words, "-s"); i > 0 && slices.ContainsFunc(words[i+1:], azureExactVersion) {
			return nil
		}
		words = words[:1]
	}
	return unpinnedInstalls(words, prev)
}

// azureNpmSpec keeps the version of an npm package only when it is exact and
// replaces an alias by the package that it names.
func azureNpmSpec(word string) string {
	if _, target, ok := strings.Cut(word, "@npm:"); ok {
		word = target
	}
	at := strings.LastIndex(word, "@")
	if at <= 0 {
		return word
	}
	if !azureExactVersion(word[at+1:]) {
		return word[:at]
	}
	return word[:at+1] + strings.TrimPrefix(word[at+1:], "=")
}

// azurePythonSpec returns a requirement on an agent package as name==version
// when it is exact and as the name otherwise; other words stay as they are.
// A requirement pinned to a commit URL is pinned too: it becomes an empty word,
// which the shared check skips.
func azurePythonSpec(word string) string {
	_, forms := azureShellForms()
	m := forms.spec.FindStringSubmatch(word)
	if m == nil {
		return word
	}
	name, spec := strings.ToLower(forms.separator.ReplaceAllString(m[1], "-")), strings.TrimSpace(m[2])
	if _, ok := packageCLIs()[name]; !ok {
		return word
	}
	exact := func(v string) bool {
		_, err := parsePEP440(strings.TrimSpace(v))
		return err == nil
	}
	if source, ok := strings.CutPrefix(spec, "@"); ok {
		if exact(source) {
			return name + "==" + strings.TrimSpace(source)
		}
		if forms.commitURL.MatchString(source) {
			return ""
		}
		return name
	}
	for _, clause := range strings.Split(spec, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(clause), "=="); ok && exact(strings.TrimPrefix(v, "=")) {
			return name + "==" + strings.TrimSpace(strings.TrimPrefix(v, "=")) // === is an exact version too
		}
	}
	return name
}

func azureExactVersion(s string) bool {
	_, err := parseSemver(strings.TrimPrefix(strings.TrimPrefix(s, "="), "v"))
	return err == nil
}
