// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"bytes"
	_ "embed" // unguarded.yaml
	"fmt"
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

// unguardedList is unguarded.yaml: per client, the programs and the flags and environment
// variables that start the client without hooks or permissions.
type unguardedList struct {
	Schema          string `yaml:"schema"`
	Revision        int    `yaml:"revision"`
	LastReview      string `yaml:"last_review"`
	ReviewedAgainst string `yaml:"reviewed_against"`
	Clients         []struct {
		Client   string   `yaml:"client"`
		Programs []string `yaml:"programs"`
		Entries  []struct {
			Flags   []string `yaml:"flags"`
			Env     []string `yaml:"env"`
			EnvNote string   `yaml:"env_note"`
			Basis   string   `yaml:"basis"`
			Source  string   `yaml:"source"`
		} `yaml:"entries"`
	} `yaml:"clients"`
}

// unguarded parses the embedded list and returns the union of its programs, of its argument
// patterns (each flag, and NAME=* for each variable) and of its variable names; programs and
// names sorted. An unknown field, another schema or an empty list is an error.
func unguarded() (programs, args, names []string, err error) {
	var l unguardedList
	dec := yaml.NewDecoder(bytes.NewReader(unguardedYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: unguarded.yaml does not parse: %w", ErrProtected, err)
	}
	if l.Schema != unguardedSchema {
		return nil, nil, nil, fmt.Errorf("%w: unguarded.yaml is not %s", ErrProtected, unguardedSchema)
	}
	for _, c := range l.Clients {
		programs = append(programs, c.Programs...)
		for _, e := range c.Entries {
			args = append(args, e.Flags...)
			for _, name := range e.Env {
				names, args = append(names, name), append(args, name+"=*")
			}
		}
	}
	if len(programs) == 0 || len(args) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: unguarded.yaml lists nothing", ErrProtected)
	}
	slices.Sort(programs)
	slices.Sort(names)
	return slices.Compact(programs), args, slices.Compact(names), nil
}

// markUnguardedEnv is the environment part of builtin/unguarded-agent (SEC-38): a non-empty
// assignment NAME=value of a listed variable — a prefix of the segment, an assignment word of
// its env or sudo wrapper, or an export earlier in the command line — is appended to the
// argument words of a segment whose program is listed, where the rule's pattern NAME=* matches
// it; the argument matchers do not see assignments otherwise. A command whose unwrapped
// segments do not line up with the classified ones, or a list that does not parse, is left as
// it is (the flag patterns still apply).
func markUnguardedEnv(s *policy.Subject) {
	sh := s.Action.Shell
	programs, _, names, err := unguarded()
	if err != nil || len(s.Args) != len(sh.Segments) {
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
		if !slices.Contains(programs, e.Program) {
			continue
		}
		for _, w := range assigns {
			name, value, ok := strings.Cut(w, "=")
			if ok && value != "" && slices.Contains(names, name) {
				s.Args[i] = append(slices.Clip(s.Args[i]), w)
			}
		}
	}
}
