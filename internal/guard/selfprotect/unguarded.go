// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"bytes"
	_ "embed" // unguarded.yaml
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
)

// unguardedYAML is the versioned list of builtin/unguarded-agent (SEC-38).
//
//go:embed unguarded.yaml
var unguardedYAML []byte

// unguardedSchema is the schema of unguarded.yaml.
const unguardedSchema = "secruna.unguarded-agent/v1"

// unguardedList is unguarded.yaml: per client, the programs, the registry packages and the
// flags and environment variables that start the client without hooks or permissions.
type unguardedList struct {
	Schema          string `yaml:"schema"`
	Revision        int    `yaml:"revision"`
	LastReview      string `yaml:"last_review"`
	ReviewedAgainst string `yaml:"reviewed_against"`
	Clients         []struct {
		Client   string   `yaml:"client"`
		Programs []string `yaml:"programs"`
		Packages []string `yaml:"packages"`
		Entries  []struct {
			Flags   []string `yaml:"flags"`
			Env     []string `yaml:"env"`
			EnvNote string   `yaml:"env_note"`
			Basis   string   `yaml:"basis"`
			Source  string   `yaml:"source"`
		} `yaml:"entries"`
	} `yaml:"clients"`
}

// unguardedSet is the union over the clients of unguarded.yaml.
type unguardedSet struct {
	programs []string // sorted
	packages []string
	args     []string // the argument patterns: each flag, and NAME=* for each variable
	names    []string // the variable names, sorted
}

// unguarded returns the union of the embedded list, parsed once per process: the hook path reads
// it for the built-in layer and for the segments of a command. Callers do not write into it.
var unguarded = sync.OnceValues(parseUnguarded) //nolint:gochecknoglobals // immutable, parsed once

// parseUnguarded parses the embedded list and returns its union, without spare capacity, so that
// an append copies. An unknown field, another schema or an empty list is an error.
func parseUnguarded() (unguardedSet, error) {
	var l unguardedList
	var u unguardedSet
	dec := yaml.NewDecoder(bytes.NewReader(unguardedYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil {
		return unguardedSet{}, fmt.Errorf("%w: unguarded.yaml does not parse: %w", ErrProtected, err)
	}
	if l.Schema != unguardedSchema {
		return unguardedSet{}, fmt.Errorf("%w: unguarded.yaml is not %s", ErrProtected, unguardedSchema)
	}
	for _, c := range l.Clients {
		u.programs, u.packages = append(u.programs, c.Programs...), append(u.packages, c.Packages...)
		for _, e := range c.Entries {
			u.args = append(u.args, e.Flags...)
			for _, name := range e.Env {
				u.names, u.args = append(u.names, name), append(u.args, name+"=*")
			}
		}
	}
	if len(u.programs) == 0 || len(u.packages) == 0 || len(u.args) == 0 {
		return unguardedSet{}, fmt.Errorf("%w: unguarded.yaml lists nothing", ErrProtected)
	}
	slices.Sort(u.programs)
	slices.Sort(u.names)
	u.programs, u.names = slices.Clip(slices.Compact(u.programs)), slices.Clip(slices.Compact(u.names))
	u.packages, u.args = slices.Clip(u.packages), slices.Clip(u.args)
	return u, nil
}

// agentRunner is the program word that markAgentRunners gives a segment that starts a listed
// client under another program name, for the evaluation only: builtin/unguarded-agent lists it.
// Like configProgram it holds "/" and NUL, so no written program word equals it.
const agentRunner = "agent/\x00runner"

// markAgentRunners marks every segment that starts a listed client through a package runner or
// a script interpreter (see runsAgent), so that builtin/unguarded-agent reads its argument
// words as it reads those of the client's own program.
func markAgentRunners(s *policy.Subject) {
	sh := s.Action.Shell
	if len(s.Args) != len(sh.Segments) || len(s.Written) != len(sh.Segments) {
		return // refused by markUnmatchable
	}
	for i, seg := range sh.Segments {
		cwd := seg.CWD
		if cwd == "" {
			cwd = s.Action.CWD
		}
		if runsAgent(seg.Program, s.Written[i], s.Args[i], cwd) {
			s.Written[i] = agentRunner
		}
	}
}

// runsAgent reports whether a segment starts a listed client under another program name: a
// package runner (npx, bunx, pnpx, or npm, pnpm, yarn and bun with exec, dlx or x) with a listed
// package, with or without a version, or a listed program; or a script inside the installed
// package (node_modules/<package>), run by its path or by an interpreter. Installing or viewing
// a package starts nothing. A list that does not parse makes every runner count; Builtin then
// has no layer at all.
func runsAgent(program, written string, args []string, cwd string) bool {
	name := strings.ToLower(program)
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".cmd")
	runner, targets := false, []string{written}
	switch name {
	case "npx", "bunx", "pnpx":
		runner, targets = true, runTargets(args)
	case "npm", "pnpm", "yarn", "bun":
		rest, ok := afterRunVerb(args)
		switch {
		case ok:
			runner, targets = true, runTargets(rest)
		case name == "bun":
			targets = runTargets(args) // bun <script>, bun run <script>
			if len(targets) > 0 && targets[0] == "run" {
				targets = runTargets(args[slices.Index(args, "run")+1:])
			}
		default:
			return false
		}
	case "node", "nodejs", "deno", "tsx", "ts-node":
		targets = runTargets(args)
	default:
		if !strings.ContainsAny(written, `/\`) {
			return false
		}
	}
	list, err := unguarded()
	if err != nil {
		return true
	}
	for i, target := range targets {
		target = strings.ToLower(target)
		// The first word may be the value of an option the pass does not know.
		if runner && i < 2 && slices.Contains(list.programs, target) {
			return true
		}
		file := strings.ReplaceAll(target, `\`, "/")
		if !strings.HasPrefix(file, "/") {
			file = strings.ToLower(strings.ReplaceAll(cwd, `\`, "/")) + "/" + file
		}
		file = path.Clean(file) + "/"
		if slices.ContainsFunc(list.packages, func(pkg string) bool {
			return runner && (target == pkg || strings.HasPrefix(target, pkg+"@")) || strings.Contains(file, "/node_modules/"+pkg+"/")
		}) {
			return true
		}
	}
	return false
}

// afterRunVerb returns the words after the verb exec, dlx or x of a package manager. Only
// options, each with at most one value, may come before the verb.
func afterRunVerb(args []string) ([]string, bool) {
	value := false
	for i, w := range args {
		switch {
		case strings.HasPrefix(w, "-"):
			value = !strings.Contains(w, "=")
		case w == "exec" || w == "dlx" || w == "x":
			return args[i+1:], true
		case value:
			value = false
		default:
			return nil, false
		}
	}
	return nil, false
}

// runTargets returns the words that may name what a runner or an interpreter starts: its first
// argument that is no option, the word after each option before it, which may be the option's
// value, and each value joined with "=". The words after them belong to the started program.
func runTargets(args []string) []string {
	var out []string
	value := false
	for i, w := range args {
		switch _, joined, ok := strings.Cut(w, "="); {
		case w == "--":
			return append(out, args[i+1:min(i+2, len(args))]...)
		case strings.HasPrefix(w, "-"):
			if value = !ok; ok {
				out = append(out, joined)
			}
		default:
			if out = append(out, w); !value {
				return out
			}
			value = false
		}
	}
	return out
}

// markUnguardedEnv is the environment part of builtin/unguarded-agent (SEC-38): a non-empty
// assignment NAME=value of a listed variable that may reach a segment which starts a listed
// client is appended to the argument words of that segment, where the rule's pattern NAME=*
// matches it; the argument matchers do not see assignments otherwise. In a POSIX shell that is a
// prefix of the segment or of a shell around it, an assignment word of their env or sudo wrapper,
// or an assignment or export anywhere in the command line: a function body or a loop runs after
// what follows it in the text, so the order is not read, nor is a reset by unset, env -u or
// env -i. Segments whose unwrapped form does not line up with the classified one, and every
// segment when the list does not parse, are left as they are (the flag patterns still apply).
func markUnguardedEnv(s *policy.Subject) {
	sh := s.Action.Shell
	list, err := unguarded()
	if err != nil || len(s.Args) != len(sh.Segments) || len(s.Written) != len(sh.Segments) {
		return
	}
	if sh.Dialect != "posix" {
		markWindowsEnv(s, list)
		return
	}
	effective, err := classify.Unwrap(sh.Command)
	if err != nil {
		return
	}
	type scoped struct {
		classify.Effective
		assigns []string // its own and those of the shells around it
	}
	var flat []scoped
	var walk func([]classify.Effective, []string)
	walk = func(es []classify.Effective, outer []string) {
		for _, e := range es {
			assigns := slices.Clone(outer)
			for _, as := range e.Source.Assigns {
				assigns = append(assigns, as.Name+"="+as.Value)
			}
			assigns = append(assigns, wrapperWords(e)...) // only NAME=value counts below
			flat = append(flat, scoped{e, assigns})
			walk(e.Inner, assigns)
		}
	}
	walk(effective, nil)
	if len(flat) != len(sh.Segments) {
		return
	}
	var exported []string
	for i, e := range flat {
		if e.Program != sh.Segments[i].Program {
			flat = flat[:i] // the segments before it still line up
			break
		}
		switch e.Program {
		case "export", "declare", "typeset", "readonly":
			exported = append(exported, e.Args...)
		case classify.ProgramNone:
			// Exported when the variable already is, by a later export NAME, or by set -a.
			exported = append(exported, e.assigns...)
		}
	}
	for i, e := range flat {
		markAssigned(s, list, i, append(slices.Clone(exported), e.assigns...))
	}
}

// markWindowsEnv is markUnguardedEnv for PowerShell and cmd, whose assignments are segments of
// their own.
func markWindowsEnv(s *policy.Subject, list unguardedSet) {
	var earlier []string
	for i, seg := range s.Action.Shell.Segments {
		if w := windowsAssign(seg.Program, s.Written[i], s.Args[i]); w != "" {
			earlier = append(earlier, w)
			continue
		}
		markAssigned(s, list, i, earlier)
	}
}

// windowsAssign returns the assignment NAME=value of a PowerShell or cmd segment, or "": the
// forms $env:NAME = value and ${env:NAME} = value, an item cmdlet on the drive env:, whose
// value is not read, and set NAME=value of cmd.
func windowsAssign(program, written string, args []string) string {
	text := written + " " + strings.Join(args, " ")
	switch strings.ToLower(program) {
	case "set":
		text = strings.Join(args, " ")
	case "set-item", "si", "new-item", "ni", "set-content", "sc":
		for _, w := range args {
			if name, ok := cutPrefixFold(w, "env:"); ok {
				return strings.Trim(name, `\/`) + "=*"
			}
		}
		return ""
	default:
		rest, ok := cutPrefixFold(strings.Replace(text, "${", "$", 1), "$env:")
		if !ok {
			return ""
		}
		text = rest
	}
	name, value, _ := strings.Cut(text, "=")
	if value = strings.TrimSpace(value); value == "" {
		return ""
	}
	return strings.TrimRight(name, " +?}") + "=" + value
}

// cutPrefixFold is strings.CutPrefix without regard to letter case, for an ASCII prefix.
func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// markAssigned appends the non-empty assignments of listed variables among words to the argument
// words of segment i when it starts a listed client. Variable names have no letter case on
// Windows, so there the name is appended as the list writes it.
func markAssigned(s *policy.Subject, list unguardedSet, i int, words []string) {
	sh := s.Action.Shell
	if !slices.Contains(list.programs, sh.Segments[i].Program) && s.Written[i] != agentRunner {
		return
	}
	for _, w := range words {
		name, value, ok := strings.Cut(w, "=")
		at := slices.IndexFunc(list.names, func(n string) bool {
			return n == name || sh.Dialect != "posix" && strings.EqualFold(n, name)
		})
		if ok && value != "" && at >= 0 {
			s.Args[i] = append(slices.Clip(s.Args[i]), list.names[at]+"="+value)
		}
	}
}

// wrapperWords returns the words of the wrappers before the program of e, with the split strings
// of env (-S, --split-string) replaced by the words they hold.
func wrapperWords(e classify.Effective) []string {
	if len(e.Wrappers) == 0 {
		return nil
	}
	words := e.Source.Args
	env := path.Base(e.Source.Program) == "env"
	for i := 0; i < len(words); i++ {
		if n := len(words) - len(e.Args) - 1; i == n && words[n] == e.Word {
			break // the program itself
		}
		if !env {
			env = path.Base(words[i]) == "env"
			continue
		}
		if value, next, ok := splitString(words, i); ok {
			words = slices.Concat(words[:i], envWords(value), words[next:])
			i--
		}
	}
	return words[:max(len(words)-len(e.Args)-1, 0)]
}

// splitString returns the value of env's split-string option at words[i], alone, joined to its
// value or last in a cluster of short options, and the index of the word after it.
func splitString(words []string, i int) (value string, next int, ok bool) {
	w := words[i]
	if v, joined := strings.CutPrefix(w, "--split-string="); joined {
		return v, i + 1, true
	}
	if w != "--split-string" {
		// Of env's other short options, those without a value may come before S.
		rest := strings.TrimLeft(strings.TrimPrefix(w, "-"), "i0v")
		if !strings.HasPrefix(w, "-") || !strings.HasPrefix(rest, "S") {
			return "", 0, false
		}
		if len(rest) > 1 {
			return rest[1:], i + 1, true
		}
	}
	if i+1 >= len(words) {
		return "", 0, false
	}
	return words[i+1], i + 2, true
}

// envWords splits the value of a split string at spaces outside quotes. The classifier has
// unwrapped the command, so the value holds no escape, variable, comment or open quote.
func envWords(value string) []string {
	var out []string
	var word strings.Builder
	var quote rune
	inWord := false
	for _, r := range value + " " {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '\'' || r == '"'):
			quote, inWord = r, true
		case quote == 0 && strings.ContainsRune(" \t\n\v\f\r", r):
			if inWord {
				out = append(out, word.String())
				word.Reset()
			}
			inWord = false
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	return out
}
