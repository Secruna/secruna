// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure

import (
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// trigger is one way a run starts, named by its Build.Reason value, with
// its trust class ("" is unknown).
type trigger struct {
	name, trust string
	loc         model.Loc
	webhooks    []string // names of the webhook resources of a ResourceTrigger
}

// pipelineTriggers returns the triggers the file declares or implies. An
// absent trigger: or pr: key means every branch and every pull request; a
// pull request can come from a fork. Only "none" switches a key off, and
// pr: none leaves unknown trust: a branch policy or the pipeline settings
// can still build pull requests. A resource trigger inherits the trust of
// what fired, which the file does not show.
func pipelineTriggers(root *parse.YAMLValue) []trigger {
	none := func(v *parse.YAMLValue) bool { return text(v) == "none" }
	var out []trigger
	if tr := get(root, "trigger"); !none(tr) {
		name := "IndividualCI"
		if text(get(tr, "batch")) == "true" {
			name = "BatchedCI"
		}
		out = append(out, trigger{name, model.CITrusted, loc(tr), nil})
	}
	pr := get(root, "pr")
	trust := model.CIFork
	if none(pr) {
		trust = ""
	}
	out = append(out, trigger{"PullRequest", trust, loc(pr), nil})
	if s := get(root, "schedules"); s != nil && len(s.Elems) > 0 {
		out = append(out, trigger{"Schedule", model.CITrusted, loc(s), nil})
	}
	res := get(root, "resources")
	var hooks []string
	fired := false
	if list := get(res, "webhooks"); list != nil {
		fired = len(list.Elems) > 0
		for _, e := range list.Elems {
			if name := text(get(e, "webhook")); name != "" {
				hooks = append(hooks, name)
			}
		}
	}
	for _, kind := range []string{"pipelines", "repositories", "containers", "packages"} {
		if list := get(res, kind); list != nil {
			fired = fired || slices.ContainsFunc(list.Elems, func(e *parse.YAMLValue) bool {
				tr := get(e, "trigger")
				return tr != nil && !none(tr) && text(tr) != "false"
			})
		}
	}
	if fired {
		out = append(out, trigger{"ResourceTrigger", "", loc(res), hooks})
	}
	return out
}

// scope is the triggers that can reach a stage, job or step: those of the
// pipeline, narrowed by the conditions on Build.Reason that must hold.
type scope struct {
	base       []trigger
	restricted bool     // allow is the complete set of possible reasons
	allow      []string // reasons, as written
	deny       []string
	at         model.Loc // of the last narrowing condition
}

func hasFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, s) })
}

// narrow applies one condition. A comparison of Build.Reason with string
// literals narrows the scope when it must hold: as the whole condition or an
// argument of and(). A condition that is not understood, or whose comparison
// may be false (or, not), leaves the wider set.
func (s scope) narrow(cond *parse.YAMLValue) scope {
	e, ok := parseCondition(text(cond))
	if !ok {
		return s
	}
	reason := func(e expr) bool {
		return !e.call && e.name == "variables" && e.index != nil && strings.EqualFold(*e.index, "Build.Reason")
	}
	literals := func(args []expr) ([]string, bool) {
		var out []string
		for _, a := range args {
			if a.lit == nil {
				return nil, false
			}
			out = append(out, *a.lit)
		}
		return out, len(out) > 0
	}
	var visit func(expr)
	visit = func(e expr) {
		args := e.args
		if (e.name == "eq" || e.name == "ne") && len(args) == 2 && reason(args[1]) {
			args = []expr{args[1], args[0]}
		}
		switch {
		case !e.call:
		case e.name == "and":
			for _, a := range args {
				visit(a)
			}
		case len(args) < 2 || !reason(args[0]):
		case e.name == "eq" && len(args) == 2, e.name == "in":
			if lits, ok := literals(args[1:]); ok {
				if s.restricted {
					lits = slices.DeleteFunc(slices.Clone(s.allow), func(x string) bool { return !hasFold(lits, x) })
				}
				s.restricted, s.allow, s.at = true, lits, loc(cond)
			}
		case e.name == "ne" && len(args) == 2, e.name == "notin":
			// An exclusion narrows only in the exact spelling: it must not
			// depend on comparisons ignoring case.
			if lits, ok := literals(args[1:]); ok && *args[0].index == "Build.Reason" {
				s.deny = append(slices.Clone(s.deny), lits...)
			}
		}
	}
	visit(e)
	return s
}

// value returns the triggers of the scope. A required reason the pipeline
// does not declare has unknown trust, except Manual, which only a user who
// may queue runs can start. No trigger left is Unknown, never an empty list.
func (s scope) value(at model.Loc) model.Value {
	list := s.base
	if s.restricted {
		list = nil
		for _, name := range s.allow {
			i := slices.IndexFunc(s.base, func(t trigger) bool { return strings.EqualFold(t.name, name) })
			switch {
			case i >= 0:
				list = append(list, s.base[i])
			case strings.EqualFold(name, "Manual"):
				list = append(list, trigger{"Manual", model.CITrusted, s.at, nil})
			default:
				list = append(list, trigger{name, "", s.at, nil})
			}
		}
	}
	items := []model.Value{}
	for _, t := range list {
		if slices.Contains(s.deny, t.name) {
			continue
		}
		v := model.CITrigger(t.name, t.trust, t.loc)
		if len(t.webhooks) > 0 {
			names := make([]model.Value, len(t.webhooks))
			for i, h := range t.webhooks {
				names[i] = model.NewString(h, "", t.loc)
			}
			v = model.NewMap(append(v.Members(), mb("webhooks", model.NewList(names, t.loc))), t.loc)
		}
		items = append(items, v)
	}
	if len(items) == 0 {
		return model.NewUnknown(reasonTriggers, at)
	}
	return model.NewList(items, at)
}

// expr is a string literal, or a name with an index (variables['x']) or arguments.
type expr struct {
	name  string // lower case
	lit   *string
	index *string
	call  bool
	args  []expr
}

// maxConditionDepth bounds the nesting of a condition that is analysed.
const maxConditionDepth = 32

type conditionParser struct {
	s        string
	i, depth int
}

// parseCondition parses name(args…); ok is false for anything else.
func parseCondition(s string) (expr, bool) {
	p := &conditionParser{s: s}
	e, ok := p.expr()
	return e, ok && p.next() == 0 && p.i == len(p.s)
}

// next skips white space and returns the next byte, 0 at the end.
func (p *conditionParser) next() byte {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

// str reads a quoted string; two quotes inside it are one quote.
func (p *conditionParser) str() (string, bool) {
	if p.next() != '\'' {
		return "", false
	}
	var out strings.Builder
	for p.i++; p.i < len(p.s); p.i++ {
		if p.s[p.i] != '\'' {
			out.WriteByte(p.s[p.i])
			continue
		}
		if p.i++; p.i >= len(p.s) || p.s[p.i] != '\'' {
			return out.String(), true
		}
		out.WriteByte('\'')
	}
	return "", false
}

// wordBytes are the bytes of a function name, a variable name or a number.
const wordBytes = "_.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

func (p *conditionParser) expr() (expr, bool) {
	if p.depth++; p.depth > maxConditionDepth {
		return expr{}, false
	}
	defer func() { p.depth-- }()
	if p.next() == '\'' {
		s, ok := p.str()
		return expr{lit: &s}, ok
	}
	start := p.i
	for p.i < len(p.s) && strings.IndexByte(wordBytes, p.s[p.i]) >= 0 {
		p.i++
	}
	if p.i == start {
		return expr{}, false
	}
	e := expr{name: strings.ToLower(p.s[start:p.i])}
	switch p.next() {
	case '[':
		p.i++
		s, ok := p.str()
		if !ok || p.next() != ']' {
			return expr{}, false
		}
		p.i++
		e.index = &s
	case '(':
		p.i++
		e.call = true
		for p.next() != ')' {
			a, ok := p.expr()
			if !ok {
				return expr{}, false
			}
			e.args = append(e.args, a)
			if c := p.next(); c == ',' {
				p.i++
			} else if c != ')' {
				return expr{}, false
			}
		}
		p.i++
	}
	return e, true
}
