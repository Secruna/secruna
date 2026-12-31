// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// RuleIndex is the index member of a compiled rule (C.6; A.5.3, complexity): what decides
// without matching whether the rule is a candidate for an action.
type RuleIndex struct {
	// Kinds are the kinds the rule names; none means every kind.
	Kinds []string `json:"kind,omitempty"`
	// Programs are the program names of a rule whose program matcher holds literal names
	// only; such a rule can match only a command with one of them as the program of a
	// segment. None means the rule is not indexed by program.
	Programs []string `json:"program,omitempty"`
}

// indexOf computes the index of a when block. A program pattern with a glob character or an
// escape is not literal, and a pattern with "/" is compared with the program word as written,
// which the action does not carry; then the rule is indexed by kind only. The keys compare
// byte for byte with the segment's program, as the matcher does (listed for kind, an anchored
// glob for program, no case folding or ".exe" removal); TestIndexProgramSpellings fails when
// the two part.
func indexOf(w When) RuleIndex {
	ix := RuleIndex{Kinds: slices.Clone([]string(w.Kind))}
	if !slices.ContainsFunc(w.Program, func(p string) bool { return strings.ContainsAny(p, `*?[{\/`) }) {
		ix.Programs = slices.Clone([]string(w.Program))
	}

	return ix
}

// ruleLists returns the rules of a document and its rules for unattended sessions.
func ruleLists(d *Document) [2][]Rule {
	if d.Unattended == nil {
		return [2][]Rule{d.Rules}
	}

	return [2][]Rule{d.Rules, d.Unattended.Rules}
}

// indexed is one rule of the policy with its place: the layer, and the list of the layer.
type indexed struct {
	layer      int
	unattended bool
	rule       *Rule
	when       json.RawMessage // the when block of a verified policy, which rule lacks; otherwise nil
}

// indexedException is one exception of the policy with its layer.
type indexedException struct {
	layer     int
	exception *Exception
	when      json.RawMessage // as for a rule
}

// postings finds the entries of a list, by ordinal, whose when block can match an action.
type postings struct {
	always    []int            // entries without kind and literal program, and relaxation targets
	byKind    map[string][]int // entries with that kind and without literal programs
	byProgram map[string][]int // entries with that literal program
}

func newPostings() postings {
	return postings{byKind: map[string][]int{}, byProgram: map[string][]int{}}
}

// add indexes the entry with the ordinal; always makes it a candidate for every action.
func (ps *postings) add(ordinal int, key RuleIndex, always bool) {
	switch {
	case always || len(key.Kinds)+len(key.Programs) == 0:
		ps.always = append(ps.always, ordinal)
	case len(key.Programs) > 0:
		for _, program := range key.Programs {
			ps.byProgram[program] = append(ps.byProgram[program], ordinal)
		}
	default:
		for _, kind := range key.Kinds {
			ps.byKind[kind] = append(ps.byKind[kind], ordinal)
		}
	}
}

// candidates returns the ordinals of the entries that can match a, ascending and distinct.
func (ps *postings) candidates(a *action.Action) []int {
	lists := [][]int{ps.always, ps.byKind[a.Kind]}

	if a.Shell != nil {
		for _, seg := range a.Shell.Segments {
			lists = append(lists, ps.byProgram[seg.Program])
		}
	}

	out := slices.Concat(lists...)

	slices.Sort(out)

	return slices.Compact(out)
}

// index finds the candidate rules and exceptions of an action. A rule has an ordinal: its
// position in the order of the layers, the rules of a layer before its unattended rules; so
// has an exception. The index only leaves out what cannot match an action without an overlong
// value, so the evaluation over the candidates gives the record of the evaluation over every
// rule and exception.
type index struct {
	postings // of rules

	rules        []indexed
	exceptions   []indexedException
	exceptionsBy postings
}

// newIndex indexes the rules and exceptions of a compiled policy. A rule that a relaxation
// or an exception names is always a candidate: step 3 of A.5.3 reads its final and
// relaxable_by even when it does not match the action. Nothing names an exception. The keys
// are the index members, which Compile and Decode compute from the when blocks.
func newIndex(c *Compiled) *index {
	ix := &index{postings: newPostings(), exceptionsBy: newPostings()}
	targets, total := map[string]bool{}, 0

	for i, l := range c.effective.Layers {
		total += len(c.Layers[i].Rules)

		for _, list := range ruleLists(l.Doc) {
			for n := range list {
				targets[list[n].Relaxes] = true
			}
		}

		for n := range l.Doc.Exceptions {
			targets[l.Doc.Exceptions[n].Relaxes] = true
		}
	}

	ix.rules = make([]indexed, 0, total)

	for i, l := range c.effective.Layers {
		lists, next := ruleLists(l.Doc), [2]int{} // each list has the order of the compiled rules

		for k := range c.Layers[i].Rules {
			r, n := &c.Layers[i].Rules[k], 0
			if r.Unattended {
				n = 1
			}

			entry := indexed{layer: i, unattended: r.Unattended, rule: &lists[n][next[n]]}
			if c.verified {
				entry.when = r.When
			}

			next[n]++

			ix.add(len(ix.rules), r.Index, targets[entry.rule.ID])
			ix.rules = append(ix.rules, entry)
		}
	}

	next := make([]int, len(c.effective.Layers))

	for k := range c.Exceptions {
		x := &c.Exceptions[k]

		entry := indexedException{layer: x.Layer, exception: &c.effective.Layers[x.Layer].Doc.Exceptions[next[x.Layer]]}
		if c.verified {
			entry.when = x.When
		}

		next[x.Layer]++

		ix.exceptionsBy.add(len(ix.exceptions), x.Index, false)
		ix.exceptions = append(ix.exceptions, entry)
	}

	return ix
}

// view returns p with the candidate rules and exceptions of a as the only ones of its layers.
// Defaults, registry and matchers are those of p. The view is nil when the when block of a
// candidate cannot be read.
func (ix *index) view(p *Policy, a *action.Action) *Policy {
	return ix.viewOf(p, ix.candidates(a), ix.exceptionsBy.candidates(a))
}

// every is view with every rule and exception as a candidate: the policy that the evaluation
// of an action the index cannot narrow reads, with the when blocks of a verified policy read.
func (ix *index) every(p *Policy) *Policy {
	rules, exceptions := make([]int, len(ix.rules)), make([]int, len(ix.exceptions))
	for n := range rules {
		rules[n] = n
	}

	for n := range exceptions {
		exceptions[n] = n
	}

	return ix.viewOf(p, rules, exceptions)
}

// viewOf is view with the given candidate ordinals, ascending. Ordinals of one layer and list
// that follow each other are a part of one copy of the candidates.
func (ix *index) viewOf(p *Policy, ordinals, exceptionOrdinals []int) *Policy {
	layers := p.Effective.Layers
	docs, unattended := make([]Document, len(layers)), make([]Unattended, len(layers))
	e, v := *p.Effective, *p
	e.Layers = slices.Clone(layers)

	for i, l := range layers {
		docs[i] = *l.Doc
		docs[i].Rules, docs[i].Unattended, docs[i].Exceptions = nil, &unattended[i], nil
		e.Layers[i].Doc = &docs[i]
	}

	rules := make([]Rule, len(ordinals))

	for from := 0; from < len(ordinals); {
		first, to := &ix.rules[ordinals[from]], from

		for ; to < len(ordinals); to++ {
			r := &ix.rules[ordinals[to]]
			if r.layer != first.layer || r.unattended != first.unattended {
				break
			}

			rules[to] = *r.rule
			if r.when != nil && strict(r.when, &rules[to].When) != nil {
				return nil
			}
		}

		// The compiled order of a layer may mix its rules and unattended rules: a later part of
		// the same list is appended, never put in place of the first.
		list, into := rules[from:to:to], &docs[first.layer].Rules
		if first.unattended {
			into = &unattended[first.layer].Rules
		}

		if *into == nil {
			*into = list
		} else {
			*into = append(*into, list...)
		}

		from = to
	}

	for _, ordinal := range exceptionOrdinals {
		x := &ix.exceptions[ordinal]
		exception := *x.exception

		if x.when != nil && strict(x.when, &exception.When) != nil {
			return nil
		}

		docs[x.layer].Exceptions = append(docs[x.layer].Exceptions, exception)
	}

	v.Effective = &e

	return &v
}

// overlong reports whether the action holds a value over the cap of SEC-5 that a matcher other
// than an argument matcher may read. Such a value is unknown to the rule that reads it, and a
// rule with an argument matcher then holds whatever its kind and program are (Policy.holds).
func overlong(s Subject) bool {
	a := s.Action
	long := func(v string) bool { return len(v) > maxSubjectBytes }

	if long(a.NativeTool) || long(a.Repo.Remote) || long(a.Repo.Branch) || slices.ContainsFunc(s.Written, long) {
		return true
	}

	if a.MCP != nil && (long(a.MCP.Server) || long(a.MCP.Tool) || len(a.MCP.Args) > maxSubjectBytes) {
		return true
	}

	return a.Shell != nil && (long(a.Shell.Command) || slices.ContainsFunc(a.Shell.Segments, func(g schema.Segment) bool {
		return long(g.Program) || long(g.Subcommand)
	}))
}

// Evaluate is Evaluate of A.5.3 over a decoded and bound policy. It visits only the rules
// and exceptions that the index gives as candidates for the action, or all of them for an
// action with an overlong value. For a policy that Check accepts the record is the one that
// the evaluation over all of them gives. A policy that is not bound, or that has a candidate
// whose when block cannot be read, has no rules to trust: the record is blocked, as for
// Evaluate without a policy.
func (c *Compiled) Evaluate(s Subject) schema.Decision {
	switch {
	case c == nil || c.policy == nil || c.index == nil:
		return Evaluate(s, nil)
	case s.Action == nil:
		return Evaluate(s, c.policy)
	case overlong(s) && c.verified:
		return Evaluate(s, c.index.every(c.policy)) // the rules of a verified policy lack their when block
	case overlong(s):
		return Evaluate(s, c.policy)
	}

	return Evaluate(s, c.index.view(c.policy, s.Action))
}
