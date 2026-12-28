// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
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
	rule       Rule
}

// indexedException is one exception of the policy with its layer.
type indexedException struct {
	layer     int
	exception Exception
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
func (ps *postings) add(ordinal int, w When, always bool) {
	switch key := indexOf(w); {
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

// newIndex indexes the rules and exceptions of an effective policy. A rule that a relaxation
// or an exception names is always a candidate: step 3 of A.5.3 reads its final and
// relaxable_by even when it does not match the action. Nothing names an exception.
func newIndex(e *Effective) *index {
	ix := &index{postings: newPostings(), exceptionsBy: newPostings()}
	targets := map[string]bool{}

	for i, l := range e.Layers {
		lists := ruleLists(l.Doc)
		for _, r := range slices.Concat(lists[0], lists[1]) {
			targets[r.Relaxes] = true
		}

		for _, x := range l.Doc.Exceptions {
			targets[x.Relaxes] = true

			ix.exceptionsBy.add(len(ix.exceptions), x.When, false)
			ix.exceptions = append(ix.exceptions, indexedException{layer: i, exception: x})
		}
	}

	for i, l := range e.Layers {
		for n, list := range ruleLists(l.Doc) {
			for _, r := range list {
				ix.add(len(ix.rules), r.When, targets[r.ID])
				ix.rules = append(ix.rules, indexed{layer: i, unattended: n == 1, rule: r})
			}
		}
	}

	return ix
}

// view returns p with the candidate rules and exceptions of a as the only ones of its layers.
// Defaults, registry and matchers are those of p. The ordinals ascend by layer and list, so
// every list is a part of one copy of the candidates.
func (ix *index) view(p *Policy, a *action.Action) *Policy {
	layers := p.Effective.Layers
	docs, unattended := make([]Document, len(layers)), make([]Unattended, len(layers))
	e, v := *p.Effective, *p
	e.Layers = slices.Clone(layers)

	for i, l := range layers {
		docs[i] = *l.Doc
		docs[i].Rules, docs[i].Unattended, docs[i].Exceptions = nil, &unattended[i], nil
		e.Layers[i].Doc = &docs[i]
	}

	ordinals := ix.candidates(a)
	rules := make([]Rule, len(ordinals))

	for from := 0; from < len(ordinals); {
		first, to := &ix.rules[ordinals[from]], from

		for ; to < len(ordinals); to++ {
			r := &ix.rules[ordinals[to]]
			if r.layer != first.layer || r.unattended != first.unattended {
				break
			}

			rules[to] = r.rule
		}

		if list := rules[from:to:to]; first.unattended {
			unattended[first.layer].Rules = list
		} else {
			docs[first.layer].Rules = list
		}

		from = to
	}

	for _, ordinal := range ix.exceptionsBy.candidates(a) {
		x := &ix.exceptions[ordinal]
		docs[x.layer].Exceptions = append(docs[x.layer].Exceptions, x.exception)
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
// the evaluation over all of them gives. A policy that is not bound has no rules to trust: the
// record is blocked, as for Evaluate without a policy.
func (c *Compiled) Evaluate(s Subject) schema.Decision {
	switch {
	case c == nil || c.policy == nil || c.index == nil:
		return Evaluate(s, nil)
	case s.Action == nil || overlong(s):
		return Evaluate(s, c.policy)
	}

	return Evaluate(s, c.index.view(c.policy, s.Action))
}
