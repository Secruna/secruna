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

// unguarded parses the embedded list and returns its union. An unknown field, another schema
// or an empty list is an error.
func unguarded() (unguardedSet, error) {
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
	u.programs, u.names = slices.Compact(u.programs), slices.Compact(u.names)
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
// assignment NAME=value of a listed variable — a prefix of the segment, an assignment word of
// its env or sudo wrapper, or an export earlier in the command line — is appended to the
// argument words of a segment that starts a listed client, where the rule's pattern NAME=* matches
// it; the argument matchers do not see assignments otherwise. A command whose unwrapped
// segments do not line up with the classified ones, or a list that does not parse, is left as
// it is (the flag patterns still apply).
func markUnguardedEnv(s *policy.Subject) {
	sh := s.Action.Shell
	list, err := unguarded()
	if err != nil || len(s.Args) != len(sh.Segments) || len(s.Written) != len(sh.Segments) {
		return
	}
	effective, err := classify.Unwrap(sh.Command)
	if err != nil {
		return
	}
	var flat []classify.Effective
	var walk func([]classify.Effective)
	walk = func(es []classify.Effective) {
		for _, e := range es {
			flat = append(flat, e)
			walk(e.Inner)
		}
	}
	walk(effective)
	if len(flat) != len(sh.Segments) {
		return
	}
	var exported []string
	for i, e := range flat {
		if e.Program != sh.Segments[i].Program {
			return
		}
		assigns := slices.Clone(exported)
		for _, as := range e.Source.Assigns {
			assigns = append(assigns, as.Name+"="+as.Value)
		}
		if n := len(e.Source.Args) - len(e.Args) - 1; len(e.Wrappers) > 0 && n > 0 {
			assigns = append(assigns, e.Source.Args[:n]...) // the wrappers' words; only NAME=value counts below
		}
		if e.Program == "export" {
			exported = append(exported, e.Args...)
			continue
		}
		if !slices.Contains(list.programs, e.Program) && s.Written[i] != agentRunner {
			continue
		}
		for _, w := range assigns {
			name, value, ok := strings.Cut(w, "=")
			if ok && value != "" && slices.Contains(list.names, name) {
				s.Args[i] = append(slices.Clip(s.Args[i]), w)
			}
		}
	}
}
