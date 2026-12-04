// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"slices"

	"github.com/secruna/secruna/internal/scan/model"
)

// groupFields returns the fields a join may list in same (scan-engine
// §4.3): file, client and scope are common fields of every node; server,
// workflow and job are fields of the kinds that have them.
func groupFields() []string {
	return []string{"file", "client", "scope", "server", "workflow", "job"}
}

// unitHas is the join unit_has (scan-engine §4.3): T when a node of the
// unit, the current node included, is selected by the subject of q, equals
// the current node on every field of same and satisfies where in one of its
// value contexts. Otherwise it is U when a candidate could still match: its
// filter, a group field, its value or its where is Unknown, a file that
// would have produced a candidate failed to parse, or the context limit was
// reached. Otherwise it is F. Its contexts count against the limit of the
// rule and unit, which the selectors, other joins and severity cases share.
func (c *planContext) unitHas(q *UnitQuery) verdict {
	if slices.ContainsFunc(q.Same, func(f string) bool { return !slices.Contains(groupFields(), f) }) {
		return unsupported()
	}
	e, kinds := c.ev, q.Subject.Kind.Values
	out := verdict{tri: False}
	undecided := func(v verdict) {
		if out.tri == False {
			out = verdict{reason: v.reason}
		}
	}
	if e.unparsed(kinds, func(string) {}) {
		undecided(verdict{reason: reasonUnparsed})
	}
	for i, n := range e.unit.Nodes {
		if !slices.Contains(kinds, n.Kind) {
			continue
		}
		root := e.root(i)
		candidate := allOf([]verdict{selected(q.Subject.Filter, root), sameGroup(q.Same, c.node, root)})
		if candidate.tri != True {
			if candidate.tri == Unknown {
				undecided(candidate)
			}
			continue
		}
		for _, vc := range contextsOf(q.Subject.Each.Values, root) {
			if !e.spend() {
				return verdict{reason: reasonLimit}
			}
			v := verdict{tri: True}
			if vc.value.IsUnknown() {
				v = verdict{reason: vc.value.UnknownReason()}
			} else if q.Where != nil {
				v = (&planContext{valueContext: vc, ev: e}).cond(q.Where)
			}
			switch v.tri {
			case True:
				return v
			case Unknown:
				undecided(v)
			case False:
			}
		}
	}
	return out
}

// unitLacks is the negation of unitHas; not assessed stays not assessed.
func (c *planContext) unitLacks(q *UnitQuery) verdict {
	v := c.unitHas(q)
	switch v.tri {
	case True:
		return verdict{tri: False}
	case False:
		return verdict{tri: True}
	case Unknown:
	}
	return v
}

// sameGroup compares the fields of same between two nodes: F when a field is
// absent on a node or differs, else U when a field is Unknown or a secret
// probe (whose text cannot be compared), else T.
func sameGroup(same []string, a, b model.Value) verdict {
	out := verdict{tri: True}
	for _, field := range same {
		x, xs := a.Get(field)
		y, ys := b.Get(field)
		_, xProbe := x.Secret()
		_, yProbe := y.Secret()
		switch {
		case xs == model.StatusAbsent || ys == model.StatusAbsent:
			return verdict{tri: False}
		case xs == model.StatusUnknown || ys == model.StatusUnknown:
			if out.tri == True {
				out = verdict{reason: cmp.Or(x.UnknownReason(), y.UnknownReason())}
			}
		case xProbe || yProbe:
			if out.tri == True {
				out = unsupported()
			}
		case !isScalar(x) || x.String() != y.String():
			return verdict{tri: False}
		}
	}
	return out
}
