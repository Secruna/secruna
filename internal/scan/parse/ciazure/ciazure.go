// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// Platform is the platform name of the nodes this package produces.
const Platform = "azure-pipelines"

// The limits of one pipeline file; past one, modelling stops with a diagnostic.
const (
	// MaxTemplateDepth is the deepest chain of local templates followed.
	MaxTemplateDepth = 5
	// MaxTemplates is the number of template references followed.
	MaxTemplates = 1_000
	// MaxNodes is the number of nodes and references of one pipeline file.
	MaxNodes = 20_000
	// maxValues bounds the variable names and env entries copied onto nodes.
	maxValues = 250_000
	// Bound retained source text and parsed trees across the root and templates,
	// including content that produces no CI node. Cached files count once.
	maxSourceBytes = 20 << 20
	maxYAMLValues  = 200_000
)

// Unknown reasons. Secret variables, the scope of the job token and the code
// of tasks are settings of the organisation: Unknown, never empty.
const (
	reasonUnparsed    = "input_unparsed"
	reasonTriggers    = "triggers_unparsed"
	reasonSecrets     = "ci_secrets_not_in_file"
	reasonScope       = "ci_token_scope_not_in_file"
	reasonAgents      = "ci_agent_steps_not_assessed"
	reasonImage       = "ci_image_unparsed"
	reasonTaskVersion = "ci_task_version_unparsed"
	reasonGitIndex    = "git_index_unavailable"
)

// Files opens files of the unit by unit-relative path with forward slashes.
// Model asks it for local templates only, never for a path that leaves the unit.
type Files interface {
	Open(name string) (io.ReadCloser, error)
}

// src is the file of an item and the chain of files that include it.
type src struct {
	file  string
	chain []string
}

// variables are the variable names and groups of the YAML, down to one
// scope, the values of the named entries in document order (an inner entry
// overrides an outer one of the same name; group values are settings), the
// file of each value from the first one that a template file holds, and each
// group declaration with its level and source file.
type variables struct {
	names, groups []string
	env, files    []model.Member
	declarations  []model.Value
}

// scoped returns v for an inner scope: appending to it leaves v as it is.
func (v variables) scoped() variables {
	return variables{
		names: slices.Clip(v.names), groups: slices.Clip(v.groups), env: slices.Clip(v.env),
		files: slices.Clip(v.files), declarations: slices.Clip(v.declarations),
	}
}

type builder struct {
	ctx   context.Context
	u     parse.UnitInput
	f     parse.FileInput
	files Files
	out   parse.Produced
	base  model.Node

	cache                    map[string]loaded
	hooks                    int // webhook names copied onto each trigger list
	repos, containers        map[string]*parse.YAMLValue
	refs                     []model.Value // references of the pipeline node
	nodes                    []model.Node  // job and step nodes
	spent, templates, values int
	sourceBytes, yamlValues  int
	stopped                  bool // a limit was reached
	incomplete               bool // jobs or steps of the pipeline are not modelled
}

// Model builds the ci_pipeline node of one Azure Pipelines file, then each
// ci_job node followed by its ci_step nodes, with local templates in place;
// source_file names the file an item was read from. A file that does not
// parse to a mapping yields no node, a diagnostic and an Unparsed record of
// the three kinds; a pipeline whose jobs or steps are not all modelled yields
// one of ci_job and ci_step. With nil files every local template is unresolved.
func Model(ctx context.Context, u parse.UnitInput, f parse.FileInput, files Files) parse.Produced {
	b := &builder{ctx: ctx, u: u, f: f, files: files, cache: map[string]loaded{}, spent: 1}
	b.base = model.Node{
		Unit: u.ID, File: f.Path, Scope: f.Scope, Client: f.Client, AlsoReadBy: slices.Clone(f.AlsoReadBy),
		GitTracked: model.NewUnknown(reasonGitIndex, model.Loc{}),
	}
	if u.Tracked != nil {
		if t := u.Tracked(f.Path); t != gitindex.TrackedUnknown {
			b.base.GitTracked = model.NewBool(t == gitindex.TrackedTrue, model.Loc{})
		}
	}
	kinds := []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
	root, ok := b.parse(f.Path, f.Data)
	if !ok {
		b.out.Unparsed = []parse.Unparsed{{Unit: u.ID, Path: f.Path, Kinds: kinds}}
		return b.out
	}
	res := get(root, "resources")
	b.repos = b.resources(get(res, "repositories"), "repository")
	b.containers = b.resources(get(res, "containers"), "container")
	origin := src{file: f.Path, chain: []string{f.Path}}
	triggers := scope{base: pipelineTriggers(root)}
	for _, t := range triggers.base {
		b.hooks += len(t.webhooks)
	}
	b.body(root, origin, triggers, variables{})
	pipeline := model.CINode(b.base, model.KindCIPipeline, loc(root),
		mb("name", str(get(root, "name"), "")), mb("platform", model.NewString(Platform, "", model.Loc{})),
		mb("pr_trigger", prTrigger(get(root, "pr"))), mb("webhooks", webhookNames(get(res, "webhooks"))),
		mb("model_complete", model.NewBool(!b.incomplete && !b.stopped, loc(root))),
		mb("triggers", triggers.value(loc(root))), mb("external_references", model.NewList(b.refs, loc(root))))
	b.out.Nodes = append([]model.Node{pipeline}, b.nodes...)
	if b.incomplete {
		b.out.Unparsed = append(b.out.Unparsed, parse.Unparsed{Unit: u.ID, Path: f.Path, Kinds: kinds[1:]})
	}
	return b.out
}

// parse parses one file of the unit under the limits of the YAML parser.
// ok is false, with a diagnostic, unless the root is a mapping.
func (b *builder) parse(name string, data []byte) (*parse.YAMLValue, bool) {
	if b.ctx.Err() == nil && !b.take(&b.sourceBytes, len(data), maxSourceBytes) {
		return nil, false
	}
	doc, diags := parse.YAML(b.ctx, parse.Input{Unit: b.u.ID, Path: name, Data: data})
	b.out.Diagnostics = append(b.out.Diagnostics, diags...)
	if doc == nil {
		return nil, false
	}
	if doc.Root == nil || doc.Root.Kind != parse.YAMLMap {
		at := parse.Location{Unit: b.u.ID, Path: name, Line: 1, Column: 1}
		b.out.Diagnostics = append(b.out.Diagnostics, parse.NewDiagnostic(parse.CodeParseError, at, "root is not a mapping"))
		return nil, false
	}
	return doc.Root, b.chargeTree(doc.Root)
}

// chargeTree bounds retained YAML values and mapping keys, including unused
// data. A single parse is already bounded by the YAML parser's file limits.
func (b *builder) chargeTree(v *parse.YAMLValue) bool {
	if v == nil {
		return true
	}
	if !b.take(&b.yamlValues, 1+len(v.Members), maxYAMLValues) {
		return false
	}
	for _, m := range v.Members {
		if !b.chargeTree(m.Value) {
			return false
		}
	}
	for _, e := range v.Elems {
		if !b.chargeTree(e) {
			return false
		}
	}
	return true
}

// take charges n to a budget. Past its limit, or past the wall-time budget
// of the context, the modelling of the file stops once, with a diagnostic.
func (b *builder) take(counter *int, n, limit int) bool {
	if b.stopped {
		return false
	}
	code, msg := parse.CodeModelLimitExceeded, "the pipeline and its templates exceed the model limit of one file"
	switch {
	case b.ctx.Err() != nil:
		code, msg = parse.CodeParseTimeout, "parse wall-time budget exceeded"
	case *counter+n <= limit:
		*counter += n
		return true
	}
	b.stopped, b.incomplete = true, true
	b.out.Diagnostics = append(b.out.Diagnostics, parse.NewDiagnostic(code, parse.Location{Unit: b.u.ID, Path: b.f.Path}, msg))
	return false
}

// spend charges one node or reference.
func (b *builder) spend() bool { return b.take(&b.spent, 1, MaxNodes) }

// body models the stages, jobs or steps of a pipeline file or of the
// template it extends.
func (b *builder) body(root *parse.YAMLValue, s src, tr scope, vars variables) {
	b.mappingInsertions(root)
	vars = vars.scoped()
	b.variables(get(root, "variables"), s, "pipeline", &vars)
	if ext := get(root, "extends"); get(ext, "template") != nil {
		if t, ts, ok := b.template(ext, s); ok {
			b.body(t, ts, tr, vars)
		}
	}
	switch {
	case get(root, "stages") != nil:
		b.each(get(root, "stages"), "stages", s, func(st *parse.YAMLValue, s src) {
			b.mappingInsertions(st)
			own := vars.scoped()
			b.variables(get(st, "variables"), s, "stage", &own)
			b.each(get(st, "jobs"), "jobs", s, func(j *parse.YAMLValue, s src) {
				b.job(j, s, get(st, "stage"), tr.narrow(get(st, "condition")), own)
			})
		})
	case get(root, "jobs") != nil:
		b.each(get(root, "jobs"), "jobs", s, func(j *parse.YAMLValue, s src) { b.job(j, s, nil, tr, vars) })
	case get(root, "steps") != nil:
		b.job(root, s, nil, tr, vars)
	}
}

// mappingInsertions marks ignored compile-time mapping members as incomplete.
// List insertions handled by each are separate and do not reach this check.
func (b *builder) mappingInsertions(v *parse.YAMLValue) {
	if v != nil {
		b.incomplete = b.incomplete || slices.ContainsFunc(v.Members, func(m parse.YAMLMember) bool {
			return strings.HasPrefix(m.Name, "${{")
		})
	}
}

// each calls fn for every item of a stages, jobs or steps list, with the
// items of local templates in place. Items under a compile-time insertion (a
// single "${{ … }}" key) are modelled as inserted: the expression is not
// evaluated. A list or item of another shape marks the pipeline incomplete.
func (b *builder) each(list *parse.YAMLValue, key string, s src, fn func(*parse.YAMLValue, src)) {
	if list == nil {
		return
	}
	if list.Kind != parse.YAMLSeq {
		b.incomplete = true
		return
	}
	for _, it := range list.Elems {
		switch {
		case b.stopped || b.ctx.Err() != nil:
			b.take(&b.spent, 0, MaxNodes) // records the time-out, if that is the cause
			return
		case it == nil || it.Kind != parse.YAMLMap:
			b.incomplete = true
		case get(it, "template") != nil:
			if root, ts, ok := b.template(it, s); ok {
				b.mappingInsertions(root)
				b.each(get(root, key), key, ts, fn)
			}
		case len(it.Members) == 1 && strings.HasPrefix(it.Members[0].Name, "${{"):
			b.each(it.Members[0].Value, key, s, fn)
		default:
			fn(it, s)
		}
	}
}

// variables adds the names and groups of a variables value, which is a
// mapping of names or a list of name, group and template entries.
func (b *builder) variables(v *parse.YAMLValue, s src, level string, out *variables) {
	if v == nil {
		return
	}
	add := func(list *[]string, name string) {
		if name != "" && b.take(&b.values, 1, maxValues) {
			*list = append(*list, name)
		}
	}
	// One macro or expression is a reference, not a secret literal.
	value := func(name string, v *parse.YAMLValue) {
		if name != "" && b.take(&b.values, 1, maxValues) {
			key := name
			if macroOnly(text(v)) {
				key = ""
			}
			out.env = append(out.env, mb(name, str(v, key)))
			if (s.file != b.f.Path || len(out.files) > 0) && b.take(&b.values, 1, maxValues) {
				out.files = append(out.files, mb(name, model.NewString(s.file, "", loc(v))))
			}
		}
	}
	if v.Kind == parse.YAMLMap {
		for _, m := range v.Members {
			add(&out.names, m.Name)
			value(m.Name, m.Value)
		}
		return
	}
	if v.Kind != parse.YAMLSeq {
		b.incomplete = true
		return
	}
	for _, e := range v.Elems {
		if get(e, "template") != nil {
			if root, ts, ok := b.template(e, s); ok {
				b.variables(get(root, "variables"), ts, level, out)
			}
			continue
		}
		// A conditional entry hides its entries: Unknown, as in the mapping
		// form. Another element without a name, group or template is not
		// modelled.
		if e.Kind == parse.YAMLMap && len(e.Members) == 1 && strings.HasPrefix(e.Members[0].Name, "${{") {
			if b.take(&b.values, 1, maxValues) {
				out.env = append(out.env, mb(e.Members[0].Name, model.NewUnknown(reasonUnparsed, loc(e))))
			}
			continue
		}
		if get(e, "name") == nil && get(e, "group") == nil {
			b.incomplete = true
			continue
		}
		add(&out.names, text(get(e, "name")))
		value(text(get(e, "name")), get(e, "value"))
		// A condition inside the entry may hold its value.
		for _, m := range e.Members {
			if strings.HasPrefix(m.Name, "${{") && b.take(&b.values, 1, maxValues) {
				out.env = append(out.env, mb(m.Name, model.NewUnknown(reasonUnparsed, loc(e))))
			}
		}
		add(&out.groups, text(get(e, "group")))
		if g := get(e, "group"); g != nil && b.take(&b.values, 4, maxValues) {
			name := str(g, "")
			if text(g) == "" || dynamic(text(g)) {
				name = model.NewUnknown(reasonUnparsed, loc(g))
				b.incomplete = true
			}
			out.declarations = append(out.declarations, model.NewMap([]model.Member{
				mb("name", name), mb("level", model.NewString(level, "", loc(g))), mb("source_file", model.NewString(s.file, "", loc(g))),
			}, loc(g)))
		}
	}
}

// job models one job, deployment job or the implicit job of a pipeline
// with steps at its root, and its steps.
func (b *builder) job(j *parse.YAMLValue, s src, stage *parse.YAMLValue, tr scope, vars variables) {
	b.mappingInsertions(j)
	vars = vars.scoped()
	// Root-level steps already inherited the pipeline's declarations.
	if get(j, "job") != nil || get(j, "deployment") != nil {
		b.variables(get(j, "variables"), s, "job", &vars)
	}
	if !b.spend() || !b.take(&b.values, len(vars.names)+len(vars.groups)+len(vars.env)+len(vars.files)+4*len(vars.declarations)+b.hooks, maxValues) {
		return
	}
	tr = tr.narrow(get(j, "condition"))
	id := get(j, "job")
	if id == nil {
		id = get(j, "deployment")
	}
	image, refs := b.image(get(j, "container"), "image")
	refs = append(refs, b.services(get(j, "services"))...)
	slot := len(b.nodes)
	b.nodes = append(b.nodes, model.Node{})
	lists := []*parse.YAMLValue{get(j, "steps")}
	deploymentSteps(get(j, "strategy"), &lists)
	index := 0
	for _, l := range lists {
		b.each(l, "steps", s, func(st *parse.YAMLValue, s src) {
			b.step(st, s, str(id, ""), slot, index, tr)
			index++
		})
	}
	sorted := func(names []string) model.Value {
		names = slices.Clone(names)
		slices.Sort(names)
		items := []model.Value{}
		for _, n := range slices.Compact(names) {
			items = append(items, model.NewString(n, "", model.Loc{}))
		}
		return model.NewList(items, loc(j))
	}
	reachable := []model.Member{
		mb("env", model.NewMap(vars.env, loc(j))), mb("vars", sorted(vars.names)), mb("groups", sorted(vars.groups)),
	}
	if len(vars.files) > 0 {
		reachable = append(reachable, mb("env_files", model.NewMap(vars.files, loc(j))))
	}
	b.nodes[slot] = model.CINode(b.base, model.KindCIJob, loc(j),
		mb("job_index", model.NewInt(int64(slot), loc(j))), mb("variable_groups", model.NewList(vars.declarations, loc(j))),
		mb("id", str(id, "")), mb("stage", str(stage, "")), mb("source_file", model.NewString(s.file, "", model.Loc{})),
		mb("condition", str(get(j, "condition"), "")), mb("platform", model.NewString(Platform, "", model.Loc{})),
		mb("triggers", tr.value(loc(j))), mb("reachable_secrets", model.NewUnknown(reasonSecrets, loc(j))),
		mb("reachable_variables", model.NewMap(reachable, loc(j))),
		mb("token_scope", model.NewUnknown(reasonScope, loc(j))), mb("image", image),
		mb("external_references", model.NewList(refs, loc(j))), mb("agent_steps", model.NewUnknown(reasonAgents, loc(j))))
}

// deploymentSteps collects the steps lists of the lifecycle hooks of a
// deployment strategy, in document order.
func deploymentSteps(v *parse.YAMLValue, out *[]*parse.YAMLValue) {
	if v == nil || v.Kind != parse.YAMLMap {
		return
	}
	for _, m := range v.Members {
		if m.Name == "steps" {
			*out = append(*out, m.Value)
		} else {
			deploymentSteps(m.Value, out)
		}
	}
}

// step models one step: a task with its name, version and major version,
// the script of a shell step or of a task's inline script input as text.
func (b *builder) step(st *parse.YAMLValue, s src, job model.Value, jobIndex, index int, tr scope) {
	b.mappingInsertions(st)
	env := get(st, "env")
	entries := 0
	if env != nil {
		entries = len(env.Members)
	}
	if !b.spend() || !b.take(&b.values, entries+b.hooks, maxValues) {
		return
	}
	null := model.NewNull(model.Loc{})
	kind, script, task, version, major := model.NewUnknown(reasonUnparsed, loc(st)), null, null, null, null
	refs := []model.Value{}
	var fromFile *model.Value
	for _, m := range st.Members {
		switch m.Name {
		case "script", "bash", "pwsh", "powershell":
			script = str(m.Value, "")
		case "task":
			var pin string
			task, version, major, pin = taskReference(m.Value)
			in := get(st, "inputs")
			taskName, _ := task.Str()
			first, second := "script", "inlineScript"
			if taskName == "AzureCLI" {
				first, second = second, first
			}
			if script = str(get(in, first), ""); script.Kind() == model.KindNull {
				script = str(get(in, second), "")
			}
			fromFile = scriptFromFile(taskName, in)
			if b.spend() {
				refs = append(refs, reference("task", str(m.Value, ""), pin))
			}
		case "checkout", "download", "downloadBuild", "getPackage", "publish", "reviewApp":
		default:
			continue
		}
		kind = model.NewString(m.Name, "", loc(m.Value))
		break
	}
	envValue := null
	if env != nil {
		envValue = model.NewUnknown(reasonUnparsed, loc(env))
		if env.Kind == parse.YAMLMap {
			members := make([]model.Member, len(env.Members))
			for i, m := range env.Members {
				// One macro or expression is a reference, not a secret literal.
				key := m.Name
				if macroOnly(text(m.Value)) {
					key = ""
				}
				members[i] = model.Member{Key: m.Name, Value: str(m.Value, key)}
			}
			envValue = model.NewMap(members, loc(env))
		}
	}
	node := model.CINode(b.base, model.KindCIStep, loc(st),
		mb("job_index", model.NewInt(int64(jobIndex), loc(st))), mb("checkout", str(get(st, "checkout"), "")),
		mb("index", model.NewInt(int64(index), loc(st))), mb("job", job), mb("source_file", model.NewString(s.file, "", model.Loc{})),
		mb("kind", kind), mb("name", str(get(st, "name"), "")), mb("display_name", str(get(st, "displayName"), "")),
		mb("condition", str(get(st, "condition"), "")), mb("task", task), mb("task_version", version), mb("task_major", major),
		mb("npm_command", str(get(get(st, "inputs"), "command"), "")),
		mb("npm_custom_command", str(get(get(st, "inputs"), "customCommand"), "")),
		mb("persist_credentials", persistCredentials(st)),
		mb("script", script), mb("env", envValue), mb("platform", model.NewString(Platform, "", model.Loc{})),
		mb("triggers", tr.narrow(get(st, "condition")).value(loc(st))),
		mb("external_references", model.NewList(refs, loc(st))), mb("token_scope", model.NewUnknown(reasonScope, loc(st))))
	if v := get(get(st, "inputs"), "scriptType"); v != nil {
		node.Fields = append(node.Fields, mb("script_type", str(v, "")))
	}
	// Retain only the security fact, never arbitrary target text.
	if target := get(st, "target"); target != nil {
		node.Fields = append(node.Fields, mb("commands_restricted", loggingRestriction(target)))
	}
	if fromFile != nil {
		node.Fields = append(node.Fields, mb("script_from_file", *fromFile))
	}
	b.nodes = append(b.nodes, node)
}

// scriptFromFile tells whether a task runs a script file, so that its inline
// script input is not what runs: true, Unknown for a mode that cannot be read,
// and nil for the inline mode or a task without modes. A task that names
// neither a mode nor a file is read as inline.
func scriptFromFile(task string, in *parse.YAMLValue) *model.Value {
	mode, inline, file := "targetType", "inline", "filePath"
	switch task {
	case "Bash", "PowerShell":
	case "AzureCLI":
		mode, inline, file = "scriptLocation", "inlineScript", "scriptPath"
	default:
		return nil
	}
	v, path := get(in, mode), get(in, file)
	out := model.NewUnknown(reasonUnparsed, loc(v))
	switch {
	case v == nil && path == nil, strings.EqualFold(text(v), inline):
		return nil
	case v == nil:
		out = model.NewBool(true, loc(path))
	case strings.EqualFold(text(v), file):
		out = model.NewBool(true, loc(v))
	}
	return &out
}

func loggingRestriction(target *parse.YAMLValue) model.Value {
	commands := get(target, "commands")
	switch {
	case scalar(target) && !dynamic(text(target)):
		return model.NewBool(false, loc(target))
	case target.Kind == parse.YAMLMap && commands == nil:
		for _, m := range target.Members {
			if dynamic(m.Name) {
				return model.NewUnknown(reasonUnparsed, loc(target))
			}
		}
		return model.NewBool(false, loc(target))
	case text(commands) == "restricted", text(commands) == "any":
		return model.NewBool(text(commands) == "restricted", loc(commands))
	default:
		return model.NewUnknown(reasonUnparsed, loc(target))
	}
}

// mb is one field of a node.
func mb(key string, v model.Value) model.Member { return model.Member{Key: key, Value: v} }

// get returns the value of key in mapping m, the last one when the key
// repeats, or nil.
func get(m *parse.YAMLValue, key string) *parse.YAMLValue {
	if m == nil || m.Kind != parse.YAMLMap {
		return nil
	}
	for i := len(m.Members) - 1; i >= 0; i-- {
		if m.Members[i].Name == key {
			return m.Members[i].Value
		}
	}
	return nil
}

func scalar(v *parse.YAMLValue) bool {
	return v != nil && v.Kind != parse.YAMLMap && v.Kind != parse.YAMLSeq && v.Kind != parse.YAMLNull
}

// text returns the text of a scalar, "" for anything else.
func text(v *parse.YAMLValue) string {
	if !scalar(v) {
		return ""
	}
	return v.Text
}

func loc(v *parse.YAMLValue) model.Loc {
	if v == nil {
		return model.Loc{}
	}
	return model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
}

// str converts a scalar into a model string, which redacts a secret; an
// absent or null value is null and a mapping or list is Unknown.
func str(v *parse.YAMLValue, key string) model.Value {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return model.NewNull(loc(v))
	case !scalar(v):
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
	return model.NewString(v.Text, key, loc(v))
}

// prTrigger retains the pr key: none, a list of branches or a mapping of
// filters. Any other scalar is no documented form and stays unknown.
func prTrigger(v *parse.YAMLValue) model.Value {
	if scalar(v) && text(v) != "none" {
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
	return sourceValue(v)
}

// sourceValue retains PR filters under the existing YAML depth and value budgets.
// Every scalar goes through model redaction; expressions remain unknown.
func sourceValue(v *parse.YAMLValue) model.Value {
	if v == nil {
		return model.NewNull(model.Loc{})
	}
	switch v.Kind {
	case parse.YAMLBool:
		return model.NewBool(strings.EqualFold(v.Text, "true"), loc(v))
	case parse.YAMLMap:
		members := make([]model.Member, 0, len(v.Members))
		for _, m := range v.Members {
			members = append(members, mb(m.Name, sourceValue(m.Value)))
		}
		return model.NewMap(members, loc(v))
	case parse.YAMLSeq:
		items := make([]model.Value, 0, len(v.Elems))
		for _, e := range v.Elems {
			items = append(items, sourceValue(e))
		}
		return model.NewList(items, loc(v))
	case parse.YAMLString, parse.YAMLInt, parse.YAMLFloat, parse.YAMLNull, parse.YAMLOther:
		if dynamic(text(v)) {
			return model.NewUnknown(reasonUnparsed, loc(v))
		}
		return str(v, "")
	}
	return model.NewUnknown(reasonUnparsed, loc(v))
}

func webhookNames(v *parse.YAMLValue) model.Value {
	items := []model.Value{}
	if v != nil {
		if v.Kind != parse.YAMLSeq {
			return model.NewUnknown(reasonUnparsed, loc(v))
		}
		for _, e := range v.Elems {
			name := get(e, "webhook")
			if !scalar(name) || dynamic(text(name)) {
				return model.NewUnknown(reasonUnparsed, loc(v))
			}
			items = append(items, str(name, ""))
		}
	}
	return model.NewList(items, loc(v))
}

func persistCredentials(st *parse.YAMLValue) model.Value {
	v := get(st, "persistCredentials")
	if get(st, "checkout") == nil {
		return model.NewNull(loc(v))
	}
	// The YAML core schema spells booleans true, True and TRUE; every other
	// spelling (yes, on, 1, tRUE, a macro) is not assessed, never read as false.
	switch {
	case v == nil, slices.Contains([]string{"false", "False", "FALSE"}, text(v)):
		return model.NewBool(false, loc(v))
	case slices.Contains([]string{"true", "True", "TRUE"}, text(v)):
		return model.NewBool(true, loc(v))
	default:
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
}
