// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"path"
	"slices"
	"strconv"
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

// maxListedSteps caps the steps that one workflow file lists itself and
// through local reusable workflows. A step node takes far more memory than
// its YAML, so the node limit of the parser is no bound for it; the job whose
// steps exceed the cap has none and is Unknown.
const maxListedSteps = 5000

// entries returns the entries of one steps sequence, the index of step i
// being base+i. A local action (uses: ./path) is followed by the steps of
// its composite, one level deep: a local action inside a composite is not
// expanded and its composite_expanded is Unknown. known is false when steps
// is not a sequence, exceeds maxListedSteps or has a step that is not a
// mapping.
func (sp *stepProducer) entries(steps *YAMLValue, base int, reusable model.Value, source string) ([]stepEntry, bool) {
	null := model.NewNull(model.Loc{})
	if sp.listed += len(steps.Elems); steps.Kind != YAMLSeq || sp.listed > maxListedSteps {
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
			inner, file, e.expanded = sp.expandComposite(dir, st)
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

// localFile is one local file as read by readYAML: found is true when it
// could be read, root is nil unless it parses to a mapping.
type localFile struct {
	root  *YAMLValue
	found bool
}

// readYAML reads and parses one unit file, once per producer. The
// diagnostics of a file that does not parse are the producer's, except for a
// file that the scan parses by itself.
func (sp *stepProducer) readYAML(p string) localFile {
	if f, ok := sp.reads[p]; ok {
		return f
	}
	var f localFile
	if sp.in.ReadFile != nil {
		if data, err := sp.in.ReadFile(p, MaxFileBytes); err == nil {
			f.found = true
			doc, diags := YAML(sp.ctx, Input{Unit: sp.u.ID, Path: p, Data: data})
			if doc != nil && doc.Root != nil && doc.Root.Kind == YAMLMap {
				f.root = doc.Root
			} else if doc != nil {
				diags = append(diags, sp.localError(p, "root is not a mapping"))
			}
			if !strings.HasPrefix(p, ".github/workflows/") && !strings.HasPrefix(p, ".github/actions/") {
				sp.diags = append(sp.diags, diags...)
			}
		}
	}
	if sp.reads == nil {
		sp.reads = map[string]localFile{}
	}
	sp.reads[p] = f
	return f
}

func (sp *stepProducer) localError(p, msg string) Diagnostic {
	return NewDiagnostic(CodeParseError, Location{Unit: sp.u.ID, Path: p}, msg)
}

// unread records, once per path, that the local file p could not be read.
func (sp *stepProducer) unread(p string) {
	d := sp.localError(p, "local action or workflow file could not be read")
	if !slices.Contains(sp.diags, d) {
		sp.diags = append(sp.diags, d)
	}
}

// expandComposite returns the steps of the local action in dir as the
// calling step call runs them: inputs bound to its with, its env inherited
// and every position moved to it. It also returns the file they come from,
// and composite_expanded: true for a composite, false for another kind of
// action, Unknown when the action file cannot be read or its runs is
// malformed, or when its steps would exceed maxExpandedSteps, its bound
// values the substitution limit or its copies the YAML node limit.
func (sp *stepProducer) expandComposite(dir string, call *YAMLValue) ([]*YAMLValue, string, model.Value) {
	unknown := model.NewUnknown(reasonLocalUnread, model.Loc{})
	file := path.Join(dir, "action.yml")
	action := sp.readYAML(file)
	if !action.found {
		file = path.Join(dir, "action.yaml")
		action = sp.readYAML(file)
	}
	if !action.found {
		sp.unread(path.Join(dir, "action.yml"))
	}
	runs := yamlMember(action.root, "runs")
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
	limit := model.NewUnknown(reasonExpansionLimit, model.Loc{})
	if sp.expanded+len(steps.Elems) > maxExpandedSteps || sp.copied > MaxYAMLNodes {
		return nil, "", limit
	}
	b := &inputBinder{vals: map[string]string{actionPathRef: path.Join("${{ github.workspace }}", dir)}, conds: map[*YAMLValue]bool{}, at: call.Pos, used: &sp.bound, copied: &sp.copied}
	b.inputs(contextInputs, yamlMember(action.root, "inputs"), yamlMember(call, "with"))
	b.conditions(steps)
	out := make([]*YAMLValue, len(steps.Elems))
	for i, st := range steps.Elems {
		out[i] = b.withEnv(yamlMember(call, "env"), b.bind(st))
	}
	if sp.bound > maxBoundBytes || sp.copied > MaxYAMLNodes {
		return nil, "", limit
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

// withEnv returns the step st with the variables of outer added to its env,
// which wins for a name in both. An env that is not a mapping stands for
// both: the result is Unknown. Beyond MaxYAMLNodes nothing is added.
func (b *inputBinder) withEnv(outer, st *YAMLValue) *YAMLValue {
	if outer == nil || outer.Kind == YAMLNull || st.Kind != YAMLMap {
		return st
	}
	if *b.copied += len(outer.Members); *b.copied > MaxYAMLNodes {
		return st
	}
	env := *outer
	if own := yamlMember(st, "env"); own != nil && own.Kind != YAMLNull {
		if own.Kind != YAMLMap {
			return st
		}
		if outer.Kind == YAMLMap {
			env.Members = slices.DeleteFunc(slices.Clone(outer.Members), func(m YAMLMember) bool { return yamlMember(own, m.Name) != nil })
			env.Members = append(env.Members, own.Members...)
		}
	}
	c := *st
	c.Members = append(slices.Clone(st.Members), YAMLMember{Name: "env", KeyPos: st.Pos, Value: &env})
	return &c
}

const (
	contextInputs  = "inputs"
	contextSecrets = "secrets"
	actionPathRef  = "github.action_path"
)

// maxBoundBytes caps the text that input values add to the local actions
// and workflows of one workflow file; beyond it they are not expanded.
const maxBoundBytes = MaxFileBytes

// inputBinder replaces the references to inputs, secrets and
// github.action_path in a local action or reusable workflow by the caller's
// values.
type inputBinder struct {
	vals   map[string]string // by "<context>.<name>", lowercase
	conds  map[*YAMLValue]bool
	at     YAMLPos
	used   *int // bytes bound so far (maxBoundBytes)
	copied *int // nodes, inputs and variables copied so far (MaxYAMLNodes)
}

// inputs binds "<prefix>.<name>" to the caller's value in with, else to the
// input's default in inputs.
func (b *inputBinder) inputs(prefix string, inputs, with *YAMLValue) {
	set := func(name string, v *YAMLValue) {
		if v != nil && v.Kind != YAMLMap && v.Kind != YAMLSeq {
			b.vals[prefix+"."+strings.ToLower(name)] = v.Text
		}
	}
	if inputs != nil {
		*b.copied += len(inputs.Members)
		for _, m := range inputs.Members {
			set(m.Name, yamlMember(m.Value, "default"))
		}
	}
	if with != nil {
		for _, m := range with.Members {
			set(m.Name, m.Value)
		}
	}
}

// conditions records the if of every step, which is an expression also
// without ${{ }}.
func (b *inputBinder) conditions(steps *YAMLValue) {
	if steps != nil {
		for _, st := range steps.Elems {
			b.conds[yamlMember(st, "if")] = true
		}
	}
}

// bind returns a copy of v with every bound reference replaced and all
// positions at b.at: the positions of the copy are in the calling file.
// Beyond MaxYAMLNodes it copies nothing, and the caller drops the result.
func (b *inputBinder) bind(v *YAMLValue) *YAMLValue {
	if v == nil {
		return nil
	}
	if *b.copied++; *b.copied > MaxYAMLNodes {
		return v
	}
	c := *v
	c.Pos = b.at
	c.Members = make([]YAMLMember, len(v.Members))
	for i, m := range v.Members {
		c.Members[i] = YAMLMember{Name: m.Name, KeyPos: b.at, Value: b.bind(m.Value)}
	}
	c.Elems = make([]*YAMLValue, len(v.Elems))
	for i, e := range v.Elems {
		c.Elems[i] = b.bind(e)
	}
	c.Text = b.text(v.Text, b.conds[v])
	return &c
}

// text binds the references in the ${{ }} expressions of s. An expression
// that is one reference becomes the value as written, except in a condition
// (cond), where the value must not become syntax. An expression that does
// not lex stays as it is; one whose value does not lex becomes that value,
// so that it stays unparsed.
func (b *inputBinder) text(s string, cond bool) string {
	if cond && !strings.Contains(s, "${{") {
		toks, _, err := lexGHA(s, 0, false)
		if err != nil {
			return s
		}
		out, bound, bad := b.expression(toks)
		switch {
		case bad != "":
			return bad
		case bound:
			return ghaTokenText(out)
		}
		return s
	}
	var out strings.Builder
	for {
		k := strings.Index(s, "${{")
		if k < 0 {
			break
		}
		out.WriteString(s[:k])
		toks, end, err := lexGHA(s, k+3, true)
		expr := s[k:end]
		s = s[end:]
		if err == nil {
			if key, n := ghaBoundRef(toks, 0); n == len(toks) && !cond {
				if val, ok := b.value(key); ok {
					expr = val
				}
			} else if bt, bound, bad := b.expression(toks); bad != "" {
				expr = bad
			} else if bound {
				expr = "${{ " + ghaTokenText(bt) + " }}"
			}
		}
		out.WriteString(expr)
	}
	return out.String() + s
}

// value returns the value bound to key and counts its size; beyond
// maxBoundBytes nothing is bound any more.
func (b *inputBinder) value(key string) (string, bool) {
	val, ok := b.vals[key]
	if !ok || *b.used > maxBoundBytes {
		return "", false
	}
	*b.used += len(val)
	return val, true
}

// expression replaces the bound references in toks by their values. bad is a
// value that has an expression that does not lex.
func (b *inputBinder) expression(toks []GHAToken) (out []GHAToken, bound bool, bad string) {
	for i := 0; i < len(toks); {
		key, n := ghaBoundRef(toks, i)
		if n > 0 {
			if val, ok := b.value(key); ok {
				vt, lexes := ghaValueTokens(val)
				if !lexes {
					return nil, false, val
				}
				out, bound, i = append(out, vt...), true, i+n
				continue
			}
		}
		out, i = append(out, toks[i]), i+1
	}
	return out, bound, ""
}

// ghaBoundRef reads the reference context.name or context['name'] at toks[i]
// and returns its key in lowercase and its number of tokens, 0 when there is
// none or it is part of a longer path.
func ghaBoundRef(toks []GHAToken, i int) (string, int) {
	if i >= len(toks) || toks[i].Kind != GHATokIdent || isOp(toks, i-1, ".") {
		return "", 0
	}
	n := 0
	switch {
	case isOp(toks, i+1, ".") && i+2 < len(toks) && toks[i+2].Kind == GHATokIdent:
		n = 3
	case isOp(toks, i+1, "[") && isOp(toks, i+3, "]") && toks[i+2].Kind == GHATokString:
		n = 4
	}
	if n == 0 || isOp(toks, i+n, ".") || isOp(toks, i+n, "[") {
		return "", 0
	}
	return strings.ToLower(toks[i].Text + "." + toks[i+2].Text), n
}

// ghaValueTokens returns the tokens that stand for an input value in an
// expression: a string literal, the reference that is the whole value, or
// the format() call that builds the text, because an input is a string
// whatever its expression yields. ok is false when an expression in val does
// not lex.
func ghaValueTokens(val string) (toks []GHAToken, ok bool) {
	braces := strings.NewReplacer("{", "{{", "}", "}}")
	var format strings.Builder
	var args [][]GHAToken
	rest := val
	for {
		k := strings.Index(rest, "${{")
		if k < 0 {
			break
		}
		expr, end, err := lexGHA(rest, k+3, true)
		if err != nil {
			return nil, false
		}
		if k == 0 && end == len(val) && ghaPlainRef(expr) {
			return expr, true
		}
		format.WriteString(braces.Replace(rest[:k]) + "{" + strconv.Itoa(len(args)) + "}")
		args, rest = append(args, expr), rest[end:]
	}
	if len(args) == 0 {
		return []GHAToken{{GHATokString, val}}, true
	}
	toks = []GHAToken{{GHATokIdent, "format"}, {GHATokOp, "("}, {GHATokString, format.String() + braces.Replace(rest)}}
	for _, a := range args {
		toks = append(append(toks, GHAToken{GHATokOp, ","}), a...)
	}
	return append(toks, GHAToken{GHATokOp, ")"}), true
}

// ghaPlainRef reports whether toks are one context path without a call or
// an operator.
func ghaPlainRef(toks []GHAToken) bool {
	return len(toks) > 0 && toks[0].Kind == GHATokIdent && !slices.ContainsFunc(toks, func(t GHAToken) bool {
		return t.Kind == GHATokOp && !slices.Contains([]string{".", "[", "]", "*"}, t.Text)
	})
}

// ghaTokenText writes toks as expression text.
func ghaTokenText(toks []GHAToken) string {
	var out strings.Builder
	for i, t := range toks {
		op := t.Kind == GHATokOp
		tight := i == 0 || op && strings.Contains(".[]),", t.Text) || op && t.Text == "(" && toks[i-1].Kind == GHATokIdent ||
			toks[i-1].Kind == GHATokOp && strings.Contains(".[(!", toks[i-1].Text)
		if !tight {
			out.WriteByte(' ')
		}
		if t.Kind == GHATokString {
			out.WriteString("'" + strings.ReplaceAll(t.Text, "'", "''") + "'")
			continue
		}
		out.WriteString(t.Text)
	}
	return out.String()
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
// and secrets bound, and its positions moved to the caller's uses; its steps
// carry the env of its workflow and job, which are no nodes of the caller.
// Composite actions in it are expanded; a job that calls another workflow is
// not followed. It also returns the bound workflow; nil, and known false,
// when the workflow cannot be read or its copies exceed a limit.
func (sp *stepProducer) reusableGroups(job, uses *YAMLValue, ifs []*YAMLValue) ([]stepGroup, *YAMLValue, bool) {
	p, ok := localPath(uses.Text)
	if !ok {
		return nil, nil, false
	}
	called := sp.readYAML(p)
	if !called.found {
		sp.unread(p)
	}
	jobs := yamlMember(called.root, "jobs")
	if jobs == nil || jobs.Kind != YAMLMap || sp.copied > MaxYAMLNodes {
		return nil, nil, false
	}
	b := &inputBinder{vals: map[string]string{}, conds: map[*YAMLValue]bool{}, at: uses.Pos, used: &sp.bound, copied: &sp.copied}
	b.inputs(contextInputs, yamlMember(reusableTrigger(called.root), "inputs"), yamlMember(job, "with"))
	b.inputs(contextSecrets, nil, yamlMember(job, "secrets"))
	for _, m := range jobs.Members {
		b.conds[yamlMember(m.Value, "if")] = true
		b.conditions(yamlMember(m.Value, "steps"))
	}
	root := b.bind(called.root)
	if sp.bound > maxBoundBytes || sp.copied > MaxYAMLNodes {
		return nil, nil, false
	}
	var out []stepGroup
	known, base := true, 0
	for _, m := range yamlMember(root, "jobs").Members {
		steps := yamlMember(m.Value, "steps")
		if steps == nil {
			continue
		}
		for i, st := range steps.Elems {
			steps.Elems[i] = b.withEnv(yamlMember(root, "env"), b.withEnv(yamlMember(m.Value, "env"), st))
		}
		if sp.copied > MaxYAMLNodes {
			return nil, nil, false
		}
		reusable := model.NewMap([]model.Member{{Key: "path", Value: str(p)}, {Key: "job", Value: str(m.Name)}}, model.Loc{})
		entries, k := sp.entries(steps, base, reusable, p)
		known = known && k
		base += len(steps.Elems)
		analyse(root, m.Value, entries)
		perms := yamlMember(m.Value, "permissions")
		if perms == nil {
			perms = yamlMember(root, "permissions")
		}
		out = append(out, stepGroup{root: root, job: m.Value, ifs: append(slices.Clone(ifs), yamlMember(m.Value, "if")), entries: entries, perms: perms})
	}
	return out, root, known
}

// calledPermissions are the effective permissions of a job of a called
// workflow that declares own (nil: nothing): per scope the lower of the
// caller's level and its own, because a called workflow can only reduce the
// token. A scope is none when either side is none, else Unknown when either
// side is.
func calledPermissions(caller model.Value, own *YAMLValue) model.Value {
	if own == nil {
		return caller
	}
	eff := effectivePermissions(declaredPermissions(own))
	if caller.IsUnknown() && eff.IsUnknown() {
		return caller
	}
	var out []model.Member
	for _, m := range slices.Concat(caller.Members(), eff.Members()) {
		if slices.ContainsFunc(out, func(o model.Member) bool { return o.Key == m.Key }) {
			continue
		}
		level := permWrite
		unknown := false
		for _, side := range []model.Value{caller, eff} {
			v, st := side.Get(m.Key)
			l, _ := v.Str()
			switch {
			case st == model.StatusAbsent || l == permNone:
				level = permNone
			case st == model.StatusUnknown:
				unknown = true
			case l == permRead && level == permWrite:
				level = permRead
			}
		}
		v := str(level)
		if unknown && level != permNone {
			v = model.NewUnknown(reasonPermissionValue, model.Loc{})
		}
		out = append(out, model.Member{Key: m.Key, Value: v})
	}
	return model.NewMap(out, eff.Loc())
}
