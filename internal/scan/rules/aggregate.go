// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// Group is the hits of one finding, in context order, and the sources of its
// evidence fields (scan-engine §4.3 step 6). With aggregate none a field
// is the value of the one hit; with subject, file and unit it is the list of
// the values of the hits in context order. The values are as resolved: fn,
// max_length and redaction are applied where the finding is built.
type Group struct {
	Hits     []PlanHit
	Evidence map[string]model.Value
}

// Aggregate groups the hits of Evaluate by report.aggregate: none (one group
// per hit), subject (per node), file or unit, in the order of the first hit
// of each group. Before that, a hit of a later branch with the same anchor
// and the same discriminator fields as a hit of an earlier branch is
// dropped: it would be the same finding, and the first branch in file order
// wins (step 5). The anchor here is the subject node, and the pointer of the
// value unless report.location is subject. The discriminator fields are the
// {{field}} names of the template, read with the syntax the loader checks; a
// field whose text cannot be compared (not an evidence field, Unknown, or a
// secret probe anywhere in it) keeps the hit, so that no finding is lost.
func (p *Plan) Aggregate(hits []PlanHit, env Env) []Group {
	if p == nil || p.Rule == nil {
		return nil // no plan made by Compile: it has no hits either
	}
	report := p.Rule.Report
	var discriminator []string
	if report.Fingerprint != nil && report.Fingerprint.Discriminator != nil {
		for _, m := range templateField.FindAllStringSubmatch(*report.Fingerprint.Discriminator, -1) {
			discriminator = append(discriminator, m[1])
		}
	}
	var (
		groups []Group
		lists  = report.Aggregate != "" && report.Aggregate != "none"
		byKey  = map[string]int{}    // group key → index in groups
		branch = map[string]string{} // anchor and discriminator → branch of the first hit
	)
	for _, h := range hits {
		root := h.Node.Root()
		evidence := make(map[string]model.Value, len(report.Evidence))
		for name, def := range report.Evidence {
			evidence[name] = source(def.From, h, root, env)
		}
		same := []string{strconv.Itoa(h.Index)}
		if report.Location != "subject" {
			same = append(same, h.Pointer)
		}
		for _, name := range discriminator {
			v, ok := evidence[name]
			if !ok || !comparableText(v) {
				same = append(same, "\x01"+h.Branch) // never the anchor of another branch
				break
			}
			same = append(same, v.String())
		}
		id := strings.Join(same, "\x00")
		if first, seen := branch[id]; seen && first != h.Branch {
			continue
		} else if !seen {
			branch[id] = h.Branch
		}
		key := strconv.Itoa(len(groups)) // none: a group of its own
		switch report.Aggregate {
		case "subject":
			key = strconv.Itoa(h.Index)
		case "file":
			key = h.Node.Unit + "\x00" + h.Node.File
		case "unit":
			key = h.Node.Unit
		}
		i, ok := byKey[key]
		if !ok || !lists {
			i = len(groups)
			byKey[key] = i
			groups = append(groups, Group{Evidence: map[string]model.Value{}})
		}
		g := &groups[i]
		g.Hits = append(g.Hits, h)
		for _, name := range slices.Sorted(maps.Keys(evidence)) {
			if lists {
				g.Evidence[name] = model.NewList(append(g.Evidence[name].Items(), evidence[name]), model.Loc{})
			} else {
				g.Evidence[name] = evidence[name]
			}
		}
	}
	return groups
}

// source returns the value of one evidence source for a hit (scan-engine
// §4.4, column from). A pointer that resolves to several values is their
// list and one that resolves to none is null; a let that is not assessed and
// a capture that was not made are null. An Unknown on a pointer path stays
// Unknown, and so is the source detector, which a selector does not have.
func source(from string, h PlanHit, root model.Value, env Env) model.Value {
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	kind, arg, _ := strings.Cut(from, ":")
	switch kind {
	case "value":
		return h.Value
	case "value_pointer":
		return str(h.Pointer)
	case "each_key":
		return str(h.EachKey)
	case "branch":
		return str(h.Branch)
	case "literal":
		return str(arg)
	case "path":
		return resolveSource(root, arg)
	case "scan":
		return resolveSource(env.Scan, arg)
	case "capture":
		if v, ok := h.Captures[arg]; ok {
			return v
		}
		return model.NewNull(model.Loc{})
	case "let":
		if tri := h.Lets[arg]; tri != Unknown {
			return model.NewBool(tri == True, model.Loc{})
		}
		return model.NewNull(model.Loc{})
	}
	return model.NewUnknown(reasonUnsupported, model.Loc{})
}

// comparableText reports whether the text of v stands for v: it holds no
// Unknown and no secret probe, whose redacted forms are alike.
func comparableText(v model.Value) bool {
	if _, probe := v.Secret(); probe || v.IsUnknown() {
		return false
	}
	for _, it := range v.Items() {
		if !comparableText(it) {
			return false
		}
	}
	for _, m := range v.Members() {
		if !comparableText(m.Value) {
			return false
		}
	}
	return true
}

func resolveSource(root model.Value, pointer string) model.Value {
	res, err := model.Resolve(root, pointer)
	switch {
	case err != nil:
		return model.NewUnknown(reasonUnsupported, model.Loc{})
	case len(res.Unknown) > 0:
		return model.NewUnknown(reasonAt(root, res.Unknown[0]), model.Loc{})
	case len(res.Hits) == 0:
		return model.NewNull(model.Loc{})
	case len(res.Hits) == 1:
		return res.Hits[0].Value
	}
	values := make([]model.Value, len(res.Hits))
	for i, h := range res.Hits {
		values[i] = h.Value
	}
	return model.NewList(values, model.Loc{})
}
