// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// Unknown reasons of composite expansion (scan-engine §4.10 definition 7).
const (
	reasonLocalUnread    = "local_action_unread"
	reasonCompositeDepth = "composite_depth"
	reasonExpansionLimit = "expansion_limit"
)

// maxExpandedSteps caps the composite steps expanded for one workflow file;
// a local action beyond it is not expanded and its caller is Unknown.
const maxExpandedSteps = 1000

// ghaInputRef is an expression that is exactly one input (or, in a local
// reusable workflow, one secret); it is replaced by the caller's with
// (secrets) value, or by the input's default.
var ghaInputRef = regexp.MustCompile(`\$\{\{\s*(inputs|secrets)\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}`)

// entries returns the entries of one steps sequence, the index of step i
// being base+i. A local action (uses: ./path) is followed by the steps of
// its composite, one level deep: a local action inside a composite is not
// expanded and its composite_expanded is Unknown. known is false when steps
// is not a sequence or a step is not a mapping.
func (sp *stepProducer) entries(steps *YAMLValue, base int, reusable model.Value, source string) ([]stepEntry, bool) {
	null := model.NewNull(model.Loc{})
	if steps.Kind != YAMLSeq {
		return nil, false
	}
	known := true
	var out []stepEntry
	for i, st := range steps.Elems {
		if st.Kind != YAMLMap {
			known = false
			continue
		}
		e := stepEntry{v: st, index: base + i, composite: null, reusable: reusable, expanded: null, source: source}
		dir, local := localAction(st)
		if !local {
			out = append(out, e)
			continue
		}
		var inner []*YAMLValue
		file := ""
		e.expanded = model.NewUnknown(reasonLocalUnread, model.Loc{})
		if dir != "" {
			inner, file, e.expanded = sp.expandComposite(dir, yamlMember(st, "with"), st.Pos)
		}
		sp.expanded += len(inner)
		out = append(out, e)
		for j, c := range inner {
			if c.Kind != YAMLMap {
				known = false
				continue
			}
			ce := stepEntry{v: c, index: e.index, reusable: reusable, expanded: null, source: file}
			ce.composite = model.NewMap([]model.Member{
				{Key: "path", Value: str(dir)}, {Key: "index", Value: model.NewInt(int64(j), model.Loc{})},
			}, model.Loc{})
			if _, nested := localAction(c); nested {
				ce.expanded = model.NewUnknown(reasonCompositeDepth, model.Loc{})
			}
			out = append(out, ce)
		}
	}
	return out, known
}

// localAction reports whether a step uses a local action and returns its
// unit-relative directory, "" when the path leaves the unit root.
func localAction(st *YAMLValue) (string, bool) {
	u := yamlMember(st, "uses")
	if u == nil || u.Kind != YAMLString || !strings.HasPrefix(u.Text, "./") {
		return "", false
	}
	p, ok := localPath(u.Text)
	if !ok {
		return "", true
	}
	return p, true
}

// localPath cleans a ./ path; ok is false when it leaves the unit root.
func localPath(s string) (string, bool) {
	p := path.Clean(strings.TrimPrefix(strings.TrimSpace(s), "./"))
	if p == ".." || strings.HasPrefix(p, "../") || path.IsAbs(p) {
		return "", false
	}
	return p, true
}

// readYAML reads and parses one unit file whose root is a mapping, once per
// producer; nil when it cannot be read, is too large, or does not parse.
func (sp *stepProducer) readYAML(p string) *YAMLValue {
	if root, ok := sp.reads[p]; ok {
		return root
	}
	var root *YAMLValue
	if sp.in.ReadFile != nil {
		data, err := sp.in.ReadFile(p, MaxFileBytes)
		if err == nil && int64(len(data)) <= MaxFileBytes {
			if doc, _ := YAML(sp.ctx, Input{Unit: sp.u.ID, Path: p, Data: data}); doc != nil && doc.Root != nil && doc.Root.Kind == YAMLMap {
				root = doc.Root
			}
		}
	}
	if sp.reads == nil {
		sp.reads = map[string]*YAMLValue{}
	}
	sp.reads[p] = root
	return root
}

// expandComposite returns the steps of the local action in dir with its
// inputs bound to with and every position moved to at (the calling step),
// the file they come from, and composite_expanded: true for a composite,
// false for another kind of action, Unknown when the action file cannot be
// read or its runs is malformed, or when its steps would exceed
// maxExpandedSteps.
func (sp *stepProducer) expandComposite(dir string, with *YAMLValue, at YAMLPos) ([]*YAMLValue, string, model.Value) {
	unknown := model.NewUnknown(reasonLocalUnread, model.Loc{})
	var root *YAMLValue
	file := ""
	for _, name := range []string{"action.yml", "action.yaml"} {
		file = path.Join(dir, name)
		if root = sp.readYAML(file); root != nil {
			break
		}
	}
	runs := yamlMember(root, "runs")
	using := yamlMember(runs, "using")
	if using == nil || using.Kind != YAMLString {
		return nil, "", unknown
	}
	if !strings.EqualFold(using.Text, "composite") {
		return nil, "", model.NewBool(false, model.Loc{})
	}
	steps := yamlMember(runs, "steps")
	if steps == nil || steps.Kind != YAMLSeq {
		return nil, "", unknown
	}
	if sp.expanded+len(steps.Elems) > maxExpandedSteps {
		return nil, "", model.NewUnknown(reasonExpansionLimit, model.Loc{})
	}
	bound := map[string]string{}
	bindInputs(bound, contextInputs, yamlMember(root, "inputs"), with)
	out := make([]*YAMLValue, len(steps.Elems))
	for i, st := range steps.Elems {
		out[i] = substituteInputs(st, bound, at)
	}
	return out, file, model.NewBool(true, model.Loc{})
}

// isActionFile reports whether file is an action definition by its name. A
// file with that name in the workflow directory is a workflow.
func isActionFile(file string) bool {
	base := path.Base(file)
	return (base == "action.yml" || base == "action.yaml") && path.Dir(file) != ".github/workflows"
}

// isAction reports whether root has the runs of an action that
// expandComposite can read: a using, and for a composite a list of steps.
func isAction(root *YAMLValue) bool {
	runs := yamlMember(root, "runs")
	using := yamlMember(runs, "using")
	if using == nil || using.Kind != YAMLString {
		return false
	}
	steps := yamlMember(runs, "steps")
	return !strings.EqualFold(using.Text, "composite") || (steps != nil && steps.Kind == YAMLSeq)
}

const (
	contextInputs  = "inputs"
	contextSecrets = "secrets"
)

// bindInputs maps "<prefix>.<name>" (lowercase) to the caller's value in
// with, else the input's default in inputs.
func bindInputs(out map[string]string, prefix string, inputs, with *YAMLValue) {
	scalar := func(v *YAMLValue) bool { return v != nil && v.Kind != YAMLMap && v.Kind != YAMLSeq }
	if inputs != nil {
		for _, m := range inputs.Members {
			if d := yamlMember(m.Value, "default"); scalar(d) {
				out[prefix+"."+strings.ToLower(m.Name)] = d.Text
			}
		}
	}
	if with != nil {
		for _, m := range with.Members {
			if scalar(m.Value) {
				out[prefix+"."+strings.ToLower(m.Name)] = m.Value.Text
			}
		}
	}
}

// substituteInputs returns a copy of v whose scalars have every bound
// ${{ inputs.NAME }} or ${{ secrets.NAME }} replaced by its value and whose
// positions are all at: the positions of the copy are in the calling file.
func substituteInputs(v *YAMLValue, bound map[string]string, at YAMLPos) *YAMLValue {
	if v == nil {
		return nil
	}
	c := *v
	c.Pos = at
	c.Members = make([]YAMLMember, len(v.Members))
	for i, m := range v.Members {
		c.Members[i] = YAMLMember{Name: m.Name, KeyPos: at, Value: substituteInputs(m.Value, bound, at)}
	}
	c.Elems = make([]*YAMLValue, len(v.Elems))
	for i, e := range v.Elems {
		c.Elems[i] = substituteInputs(e, bound, at)
	}
	c.Text = ghaInputRef.ReplaceAllStringFunc(v.Text, func(ref string) string {
		sub := ghaInputRef.FindStringSubmatch(ref)
		if val, ok := bound[sub[1]+"."+strings.ToLower(sub[2])]; ok {
			return val
		}
		return ref
	})
	return &c
}

// reusableTrigger returns the value of the trigger of class reusable in the
// on of root (definition 1), or nil.
func reusableTrigger(root *YAMLValue) *YAMLValue {
	var out *YAMLValue
	if on := yamlMember(root, "on"); on != nil && on.Kind == YAMLMap {
		for _, m := range on.Members {
			if triggerClass(m.Name) == classReusable {
				out = m.Value
			}
		}
	}
	return out
}

// reusableGroups returns one step group per job of the local reusable
// workflow called by job, numbering the steps of all its jobs in order. The
// workflow is analysed with the caller's with inputs (else their defaults)
// and secrets bound, and its positions moved to the caller's uses. Composite
// actions in it are expanded; a job that calls another workflow is not
// followed. It also returns the bound workflow; nil, and known false, when the
// workflow cannot be read.
func (sp *stepProducer) reusableGroups(job, uses *YAMLValue, ifs []*YAMLValue) ([]stepGroup, *YAMLValue, bool) {
	p, ok := localPath(uses.Text)
	var root *YAMLValue
	if ok {
		root = sp.readYAML(p)
	}
	if root != nil {
		bound := map[string]string{}
		bindInputs(bound, contextInputs, yamlMember(reusableTrigger(root), "inputs"), yamlMember(job, "with"))
		if secrets := yamlMember(job, "secrets"); secrets != nil && secrets.Kind == YAMLMap {
			bindInputs(bound, contextSecrets, nil, secrets)
		}
		root = substituteInputs(root, bound, uses.Pos)
	}
	jobs := yamlMember(root, "jobs")
	if jobs == nil || jobs.Kind != YAMLMap {
		return nil, nil, false
	}
	var out []stepGroup
	known, base := true, 0
	for _, m := range jobs.Members {
		steps := yamlMember(m.Value, "steps")
		if steps == nil {
			continue
		}
		reusable := model.NewMap([]model.Member{{Key: "path", Value: str(p)}, {Key: "job", Value: str(m.Name)}}, model.Loc{})
		entries, k := sp.entries(steps, base, reusable, p)
		known = known && k
		base += len(steps.Elems)
		analyse(root, m.Value, entries)
		out = append(out, stepGroup{root: root, job: m.Value, ifs: append(slices.Clone(ifs), yamlMember(m.Value, "if")), entries: entries})
	}
	return out, root, known
}
