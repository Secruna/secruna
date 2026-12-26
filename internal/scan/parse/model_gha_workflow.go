// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
)

// The node kinds of a workflow file (scan-engine §3.4).
const (
	KindWorkflow = "workflow"
	KindJob      = "job"
)

// The trigger classes of scan-engine §4.10 definition 1.
const (
	classPrivUntrusted = "priv_untrusted"
	classPR            = "pr"
	classTrusted       = "trusted"
	classReusable      = "reusable"
	classUnknown       = "unknown"
)

// Unknown reasons of the workflow and job nodes.
const (
	reasonTriggers = "triggers_unparsed"
	reasonRunner   = "runner_unknown"
)

// GHAConfig is the gha section of the scan configuration that the workflow
// producer reads.
type GHAConfig struct {
	// DefaultWorkflowPermissions is gha.default_workflow_permissions: read,
	// write, or "" when not configured (then Unknown).
	DefaultWorkflowPermissions string
}

var (
	ghaExpression = regexp.MustCompile(`\$\{\{([\s\S]*?)\}\}`)
	hostedRunner  = regexp.MustCompile(`^(ubuntu|windows|macos)-[0-9a-z.-]+$`)
)

// allSecretsRef stands for every secret of the repository.
const allSecretsRef = "*"

// triggerClass returns the class of one event from the data list
// gha_trigger_classes, whose values are "<event> <class>" (definition 1).
// Event names are compared case-sensitively; an event not in the list is
// unknown.
func triggerClass(event string) string {
	for _, v := range scanrules.BuiltinListValues("gha_trigger_classes") {
		if e, class, _ := strings.Cut(v, " "); e == event {
			return class
		}
	}
	return classUnknown
}

// ModelWorkflow builds the workflow node and one job node per job of one
// workflow file (scan-engine §3.4, §4.10 definitions 1, 3 and 4), in
// document order. A file that does not parse, or whose root is not a
// mapping, yields no node, a diagnostic and an Unparsed record naming
// workflow and job; jobs that are not a mapping of mappings yield an
// Unparsed record naming job, and so does a job whose id holds a secret: the
// id is redacted, so nothing could refer to its node. A valid action
// definition yields nothing: it has no jobs, and its steps are steps of the
// workflow that uses it.
func ModelWorkflow(ctx context.Context, u UnitInput, f FileInput, gha GHAConfig) Produced {
	out := modelWorkflow(ctx, u, f, gha)
	doc, _ := YAML(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	var root *YAMLValue
	if doc != nil {
		root = doc.Root
	}
	return addCIWorkflow(out, root, nil)
}

func modelWorkflow(ctx context.Context, u UnitInput, f FileInput, gha GHAConfig) Produced {
	at := Location{Unit: u.ID, Path: f.Path}
	unparsed := func(diags []Diagnostic, v *YAMLValue, msg string, kinds ...string) Produced {
		if v != nil {
			l := at
			l.Line, l.Column = v.Pos.Line, v.Pos.Column
			diags = append(diags, NewDiagnostic(CodeParseError, l, msg))
		}
		return Produced{Diagnostics: diags, Unparsed: []Unparsed{{Unit: u.ID, Path: f.Path, Kinds: kinds}}}
	}
	doc, diags := YAML(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	if doc == nil {
		return unparsed(diags, nil, "", KindWorkflow, KindJob)
	}
	root := doc.Root
	if root == nil || root.Kind != YAMLMap {
		if root == nil {
			root = &YAMLValue{Pos: YAMLPos{Line: 1, Column: 1}}
		}
		return unparsed(diags, root, "root is not a mapping", KindWorkflow, KindJob)
	}
	if isActionFile(f.Path) {
		if isAction(root) {
			return Produced{Diagnostics: diags}
		}
		return unparsed(diags, root, "action has no valid runs", KindWorkflow, KindJob)
	}
	on, triggers, classes := normaliseOn(yamlMember(root, "on"))
	reusable := model.NewUnknown(reasonTriggers, model.Loc{})
	if !triggers.IsUnknown() {
		reusable = model.NewBool(slices.ContainsFunc(triggers.Items(), func(v model.Value) bool {
			s, _ := v.Str()
			return triggerClass(s) == classReusable
		}), model.Loc{})
	}
	w := commonNode(u, f, KindWorkflow)
	w.Fields = []model.Member{
		{Key: "name", Value: optional(yamlMember(root, "name"))},
		{Key: "on", Value: on},
		{Key: "triggers", Value: triggers},
		{Key: "trigger_classes", Value: classes},
	}
	wfPerms := defaultPermissions(gha)
	if p := yamlMember(root, "permissions"); p != nil {
		wfPerms = declaredPermissions(p)
		w.Fields = append(w.Fields, model.Member{Key: "permissions", Value: wfPerms})
	}
	w.Fields = append(w.Fields,
		model.Member{Key: "env", Value: envMap(yamlMember(root, "env"))},
		model.Member{Key: "is_reusable", Value: reusable},
		model.Member{Key: "gh_aw", Value: ghAwMetadata(ctx, u, f)})
	out := Produced{Nodes: []model.Node{w}, Diagnostics: diags}
	jobs := yamlMember(root, "jobs")
	if jobs == nil || jobs.Kind != YAMLMap {
		if jobs == nil {
			jobs = root
		}
		p := unparsed(nil, jobs, "jobs is not a mapping", KindJob)
		out.Diagnostics, out.Unparsed = append(out.Diagnostics, p.Diagnostics...), p.Unparsed
		return out
	}
	wfSecrets := secretRefs(yamlMember(root, "env"), nil)
	for _, m := range jobs.Members {
		_, secretID := str(m.Name).Secret()
		if m.Value.Kind != YAMLMap || secretID {
			if len(out.Unparsed) == 0 {
				msg, v := "job is not a mapping", m.Value
				if secretID {
					msg, v = "job id holds a secret", &YAMLValue{Pos: m.KeyPos}
				}
				p := unparsed(nil, v, msg, KindJob)
				out.Diagnostics, out.Unparsed = append(out.Diagnostics, p.Diagnostics...), p.Unparsed
			}
			continue
		}
		out.Nodes = append(out.Nodes, jobNode(u, f, m.Name, m.Value, wfPerms, wfSecrets))
	}
	return out
}

// ghAwMetadata returns the metadata object in the header of a gh-aw lock
// file: null for any other workflow, Unknown when it is not a JSON object.
func ghAwMetadata(ctx context.Context, u UnitInput, f FileInput) model.Value {
	at := ghaAwHeader.FindIndex(f.Data)
	if at == nil || !strings.HasSuffix(f.Path, ".lock.yml") {
		return model.NewNull(model.Loc{})
	}
	// What precedes the object is blanked, so that positions stay those of
	// the file.
	line, _, _ := bytes.Cut(f.Data[at[1]:], []byte("\n"))
	text := bytes.Clone(f.Data[:at[1]+len(line)])
	for i := range text[:at[1]] {
		if text[i] != '\n' {
			text[i] = ' '
		}
	}
	tree, _ := JSONC(ctx, Input{Unit: u.ID, Path: f.Path, Data: text})
	if tree == nil || tree.Root == nil || tree.Root.Kind != KindObject {
		return model.NewUnknown(reasonUnparsed, model.Loc{Line: 1 + bytes.Count(text[:at[0]], []byte("\n")), Col: 1})
	}
	return object(tree.Root)
}

// jobNode builds the job node of one job; inherited is the workflow's
// declared permissions or the repository default.
func jobNode(u UnitInput, f FileInput, id string, job *YAMLValue, inherited model.Value, wfSecrets []string) model.Node {
	declared, effective := model.NewNull(model.Loc{}), effectivePermissions(inherited)
	if inherited.IsUnknown() {
		effective = inherited
	}
	if p := yamlMember(job, "permissions"); p != nil {
		declared = declaredPermissions(p)
		effective = effectivePermissions(declared)
	}
	stepsCount := model.NewInt(0, model.Loc{})
	steps := yamlMember(job, "steps")
	switch {
	case steps != nil && steps.Kind == YAMLSeq:
		stepsCount = model.NewInt(int64(len(steps.Elems)), model.Loc{})
	case steps != nil:
		stepsCount = model.NewUnknown(reasonUnparsed, model.Loc{Line: steps.Pos.Line, Col: steps.Pos.Column})
	}
	inherit := false
	if s := yamlMember(job, "secrets"); s != nil && s.Kind == YAMLString && s.Text == "inherit" {
		inherit = true
	}
	n := commonNode(u, f, KindJob)
	n.Fields = []model.Member{
		{Key: "workflow", Value: str(f.Path)},
		{Key: "id", Value: str(id)},
		{Key: "name", Value: optional(yamlMember(job, "name"))},
		{Key: "if", Value: optional(yamlMember(job, "if"))},
		{Key: "permissions_declared", Value: declared},
		{Key: "permissions_effective", Value: effective},
		{Key: "has_write", Value: hasWrite(effective)},
		{Key: "runs_on", Value: optional(yamlMember(job, "runs-on"))},
		{Key: "self_hosted", Value: selfHosted(yamlMember(job, "runs-on"))},
		{Key: "env", Value: envMap(yamlMember(job, "env"))},
		{Key: "secrets_inherit", Value: model.NewBool(inherit, model.Loc{})},
		{Key: "uses", Value: optional(yamlMember(job, "uses"))},
		{Key: "steps_count", Value: stepsCount},
		{Key: "reachable_secrets", Value: strList(jobSecrets(job, steps, wfSecrets, inherit))},
	}
	return n
}

// jobSecrets is definition 4 for one job: the secrets referenced in the
// workflow env, the job env, with and secrets map, and every step's env and
// with, except the credential inputs of an agent action step; "*" for
// secrets: inherit; sorted, and distinct without regard to case, as GitHub
// compares secret names, in the spelling that sorts first.
func jobSecrets(job, steps *YAMLValue, wfSecrets []string, inherit bool) []string {
	out := slices.Clone(wfSecrets)
	if inherit {
		out = append(out, allSecretsRef)
	}
	out = append(out, secretRefs(yamlMember(job, "env"), nil)...)
	out = append(out, secretRefs(yamlMember(job, "with"), nil)...)
	if s := yamlMember(job, "secrets"); s != nil && s.Kind == YAMLMap {
		out = append(out, secretRefs(s, nil)...)
	}
	if steps != nil && steps.Kind == YAMLSeq {
		for _, st := range steps.Elems {
			if st.Kind != YAMLMap {
				continue
			}
			var skip []string
			_, ownerRepo := usesValue(yamlMember(st, "uses"))
			if slices.Contains(scanrules.BuiltinListValues("gha_agent_actions"), ownerRepo) {
				skip = scanrules.BuiltinListValues("gha_agent_credential_inputs")
			}
			out = append(out, secretRefs(yamlMember(st, "env"), nil)...)
			out = append(out, secretRefs(yamlMember(st, "with"), skip)...)
		}
	}
	slices.Sort(out)
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(name string) bool {
		key := strings.ToLower(name)
		dup := seen[key]
		seen[key] = true
		return dup
	})
}

// secretRefs returns the secret names referenced in expressions of the
// scalars under v, skipping the top-level keys of v in skip. A reference to
// the whole secrets context, or one with a computed name, is "*" (every
// secret is reachable), and so is an expression that does not lex but names
// the context. GITHUB_TOKEN is not counted.
func secretRefs(v *YAMLValue, skip []string) []string {
	if v == nil {
		return nil
	}
	var out []string
	var walk func(*YAMLValue)
	walk = func(x *YAMLValue) {
		for _, m := range x.Members {
			walk(m.Value)
		}
		for _, e := range x.Elems {
			walk(e)
		}
		for _, expr := range GHAExpressions(x.Text, false) {
			if expr.Unparsed && strings.Contains(strings.ToLower(expr.Text), contextSecrets) {
				out = append(out, allSecretsRef)
			}
			for _, ref := range expr.Contexts {
				switch root, _, _ := strings.Cut(ref.Path, "."); {
				case root != contextSecrets || strings.EqualFold(ref.Name, "GITHUB_TOKEN"):
				case ref.Name == "":
					out = append(out, allSecretsRef)
				default:
					out = append(out, ref.Name)
				}
			}
		}
	}
	if v.Kind != YAMLMap {
		walk(v)
		return out
	}
	for _, m := range v.Members {
		if !slices.ContainsFunc(skip, func(s string) bool { return strings.EqualFold(s, m.Name) }) {
			walk(m.Value)
		}
	}
	return out
}

// normaliseOn returns on{} with every event a map holding types and
// branches (a string becomes a one-item list, absent is null), the event
// names in document order, and their distinct classes sorted. An absent or
// unparsable on is Unknown in all three; an event value that is neither
// null, a mapping nor a list (schedule) leaves the events known but on
// Unknown.
func normaliseOn(v *YAMLValue) (on, triggers, classes model.Value) {
	unknown := func() model.Value { return model.NewUnknown(reasonTriggers, model.Loc{}) }
	if v == nil {
		return unknown(), unknown(), unknown()
	}
	l := model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
	var events []YAMLMember
	switch v.Kind {
	case YAMLString:
		events = []YAMLMember{{Name: v.Text, KeyPos: v.Pos}}
	case YAMLSeq:
		for _, e := range v.Elems {
			if e.Kind != YAMLString {
				return unknown(), unknown(), unknown()
			}
			events = append(events, YAMLMember{Name: e.Text, KeyPos: e.Pos})
		}
	case YAMLMap:
		events = v.Members
	case YAMLInt, YAMLFloat, YAMLBool, YAMLNull, YAMLOther:
		return unknown(), unknown(), unknown()
	}
	var members []model.Member
	names, cls := []string{}, []string{}
	known := true
	for _, e := range events {
		names = append(names, e.Name)
		cls = append(cls, triggerClass(e.Name))
		ev, ok := normaliseEvent(e)
		known = known && ok
		members = append(members, model.Member{Key: e.Name, Value: ev})
	}
	slices.Sort(cls)
	on = model.NewMap(members, l)
	if !known {
		on = unknown()
	}
	return on, strList(names), strList(slices.Compact(cls))
}

// normaliseEvent returns the map of one event of on.
func normaliseEvent(e YAMLMember) (model.Value, bool) {
	l := model.Loc{Line: e.KeyPos.Line, Col: e.KeyPos.Column}
	members := []model.Member{{Key: "types", Value: model.NewNull(l)}, {Key: "branches", Value: model.NewNull(l)}}
	switch {
	case e.Value == nil || e.Value.Kind == YAMLNull:
	case e.Value.Kind == YAMLSeq:
		members = append(members, model.Member{Key: "entries", Value: yamlValue(e.Value, "")})
	case e.Value.Kind == YAMLMap:
		for _, m := range e.Value.Members {
			val := yamlValue(m.Value, m.Name)
			if (m.Name == "types" || m.Name == "branches") && m.Value.Kind == YAMLString {
				val = model.NewList([]model.Value{val}, val.Loc())
			}
			members = append(members, model.Member{Key: m.Name, Value: val})
		}
	default:
		return model.NewUnknown(reasonTriggers, l), false
	}
	return model.NewMap(members, l), true
}

// selfHosted is true when runs-on carries the self-hosted label, false when
// every label is a GitHub-hosted image label, and Unknown otherwise (a
// custom label, a runner group, an expression, or no runs-on).
func selfHosted(v *YAMLValue) model.Value {
	unknown := model.NewUnknown(reasonRunner, model.Loc{})
	if v == nil {
		return unknown
	}
	group := false
	if v.Kind == YAMLMap {
		group, v = yamlMember(v, "group") != nil, yamlMember(v, "labels")
	}
	labels := labelsOf(v)
	if len(labels) == 0 {
		return unknown
	}
	hosted := !group
	for _, lb := range labels {
		if lb.Kind != YAMLString {
			hosted = false
			continue
		}
		if strings.EqualFold(lb.Text, "self-hosted") {
			return model.NewBool(true, model.Loc{})
		}
		hosted = hosted && hostedRunner.MatchString(lb.Text)
	}
	if hosted {
		return model.NewBool(false, model.Loc{})
	}
	return unknown
}

// labelsOf returns the labels of a string or list runs-on value.
func labelsOf(v *YAMLValue) []*YAMLValue {
	switch {
	case v == nil:
		return nil
	case v.Kind == YAMLSeq:
		return v.Elems
	}
	return []*YAMLValue{v}
}

// envMap converts an env mapping: empty when absent, Unknown when not a
// mapping (an expression).
func envMap(v *YAMLValue) model.Value {
	switch {
	case v == nil:
		return model.NewMap(nil, model.Loc{})
	case v.Kind == YAMLMap:
		return yamlValue(v, "")
	}
	return model.NewUnknown(reasonUnparsed, model.Loc{Line: v.Pos.Line, Col: v.Pos.Column})
}

// optional converts a value that may be absent: null when absent.
func optional(v *YAMLValue) model.Value {
	if v == nil {
		return model.NewNull(model.Loc{})
	}
	return yamlValue(v, "")
}

// yamlMember returns the value of key in mapping m, the last one when the
// key repeats, or nil.
func yamlMember(m *YAMLValue, key string) *YAMLValue {
	var out *YAMLValue
	if m == nil || m.Kind != YAMLMap {
		return nil
	}
	for _, mb := range m.Members {
		if mb.Name == key {
			out = mb.Value
		}
	}
	return out
}
