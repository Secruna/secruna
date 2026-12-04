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

// index finds the candidate rules of an action. A rule has an ordinal: its position in the
// order of the layers, the rules of a layer before its unattended rules. The index only
// leaves out rules that cannot match, so the evaluation over the candidates gives the record
// of the evaluation over every rule.
type index struct {
	rules     []indexed
	always    []int            // rules without kind and literal program, and relaxation targets
	byKind    map[string][]int // rules with that kind and without literal programs
	byProgram map[string][]int // rules with that literal program
}

// newIndex indexes the rules of an effective policy. A rule that a relaxation or an
// exception names is always a candidate: step 3 of A.5.3 reads its final and relaxable_by
// even when it does not match the action.
func newIndex(e *Effective) *index {
	ix := &index{byKind: map[string][]int{}, byProgram: map[string][]int{}}
	targets := map[string]bool{}

	for _, l := range e.Layers {
		lists := ruleLists(l.Doc)
		for _, r := range slices.Concat(lists[0], lists[1]) {
			targets[r.Relaxes] = true
		}

		for _, x := range l.Doc.Exceptions {
			targets[x.Relaxes] = true
		}
	}

	for i, l := range e.Layers {
		for n, list := range ruleLists(l.Doc) {
			for _, r := range list {
				ordinal := len(ix.rules)
				ix.rules = append(ix.rules, indexed{layer: i, unattended: n == 1, rule: r})

				switch key := indexOf(r.When); {
				case targets[r.ID] || len(key.Kinds)+len(key.Programs) == 0:
					ix.always = append(ix.always, ordinal)
				case len(key.Programs) > 0:
					for _, program := range key.Programs {
						ix.byProgram[program] = append(ix.byProgram[program], ordinal)
					}
				default:
					for _, kind := range key.Kinds {
						ix.byKind[kind] = append(ix.byKind[kind], ordinal)
					}
				}
			}
		}
	}

	return ix
}

// candidates returns the ordinals of the rules that can match a, ascending and distinct.
func (ix *index) candidates(a *action.Action) []int {
	out := slices.Concat(ix.always, ix.byKind[a.Kind])

	if a.Shell != nil {
		for _, seg := range a.Shell.Segments {
			out = append(out, ix.byProgram[seg.Program]...)
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// view returns p with the candidate rules of a as the only rules of its layers. Exceptions,
// defaults, registry and matchers are those of p.
func (ix *index) view(p *Policy, a *action.Action) *Policy {
	layers := p.Effective.Layers
	docs, unattended := make([]Document, len(layers)), make([]Unattended, len(layers))
	e, v := *p.Effective, *p
	e.Layers = slices.Clone(layers)

	for i, l := range layers {
		docs[i] = *l.Doc
		docs[i].Rules, docs[i].Unattended = nil, &unattended[i]
		e.Layers[i].Doc = &docs[i]
	}

	for _, ordinal := range ix.candidates(a) {
		r := &ix.rules[ordinal]
		if r.unattended {
			unattended[r.layer].Rules = append(unattended[r.layer].Rules, r.rule)
		} else {
			docs[r.layer].Rules = append(docs[r.layer].Rules, r.rule)
		}
	}

	v.Effective = &e

	return &v
}

// Evaluate is Evaluate of A.5.3 over a decoded and bound policy. It visits only the rules
// that the index gives as candidates for the action, and the record is the one that the
// evaluation over every rule gives. A policy that is not bound has no rules to trust: the
// record is blocked, as for Evaluate without a policy.
func (c *Compiled) Evaluate(s Subject) schema.Decision {
	switch {
	case c == nil || c.policy == nil || c.index == nil:
		return Evaluate(s, nil)
	case s.Action == nil:
		return Evaluate(s, c.policy)
	}

	return Evaluate(s, c.index.view(c.policy, s.Action))
}
