// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cibitbucket

import (
	"context"
	"slices"
	"strconv"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// Client is the client and platform name of Bitbucket Pipelines nodes.
const Client = "bitbucket-pipelines"

// The reasons of Unknown values. What the file does not hold (which
// variables exist, what a run is started with) is Unknown, never empty.
const (
	reasonUnparsed   = "input_unparsed"
	reasonGitIndex   = "git_index_unavailable"
	reasonSettings   = "ci_settings_not_in_file"
	reasonAgents     = "ci_agent_steps_not_modelled"
	reasonNoPipeline = "ci_no_pipeline_in_file"
	reasonAtStart    = "ci_value_set_at_start"
)

// LimitText names the text budget in a parse_limit_exceeded diagnostic.
const LimitText parse.Limit = "ci_text_bytes"

// oidcVariable names the variable a step with oidc: true holds.
const oidcVariable = "BITBUCKET_STEP_OIDC_TOKEN"

// Input is one bitbucket-pipelines.yml.
type Input struct {
	// Unit is the unit id; Path the unit-relative path of the file.
	Unit, Path string
	// Data is the content of the file.
	Data []byte
	// MaxFileBytes is the configured size limit; zero means the default.
	MaxFileBytes int64
	// ReadFile is the reader of the unit that the parsers of the other CI
	// systems use for local includes. It is never called: a Bitbucket
	// pipeline file names no other file of its repository, and what it
	// imports from another repository is recorded as unresolved.
	ReadFile func(ctx context.Context, path string, limit int64) ([]byte, error)
}

// builder holds the state of one parse.
type builder struct {
	ctx  context.Context //nolint:containedctx // one parse, as the YAML builder of the parent package
	in   Input
	root *parse.YAMLValue
	// services are the entries of definitions.services by name.
	services map[string]*parse.YAMLValue
	// nodes are the jobs and steps in document order; nodes[0] is kept for
	// the pipeline node.
	nodes []model.Node
	// ids are the pipelines of the file, triggers one trigger per section
	// and imports the pipelines taken from another repository.
	ids, triggers, imports []model.Value
	sections               []string
	// failed is the first error; it ends the parse without nodes.
	failed *parse.Diagnostic
	// convert is model.NewString, which runs the secret detector.
	convert convertFunc
	// texts are the strings converted so far, one entry for all the uses of
	// an aliased string.
	texts map[textKey]model.Value
	// spent is the text converted so far, each use of an aliased string
	// included.
	spent int
}

// convertFunc turns text under a key into a string value, redacted when it
// holds a credential.
type convertFunc func(s, key string, at model.Loc) model.Value

// textKey is what a converted string depends on. A value reached through an
// alias has the position of its anchor, so its uses share one key.
type textKey struct {
	s, key string
	at     model.Loc
}

// pipeline is one pipeline of the file while its items are read.
type pipeline struct {
	id       string
	pattern  model.Value
	triggers model.Value
	// env are the variables of a custom pipeline, envUnknown is set when one
	// of them is not understood; jobs counts its steps.
	env        []model.Member
	envUnknown bool
	jobs       int
}

// Parse builds the CI nodes of one pipeline file: the ci_pipeline node, then
// each job followed by its steps. A file that does not parse, or that
// exceeds a limit, yields diagnostics, no node and an Unparsed record.
func Parse(ctx context.Context, in Input) parse.Produced {
	return parseWith(ctx, in, model.NewString)
}

// parseWith is Parse with the conversion of strings as a parameter, so that
// a test can count the strings that reach the secret detector.
func parseWith(ctx context.Context, in Input, convert convertFunc) parse.Produced {
	doc, diags := parse.YAML(ctx, parse.Input{Unit: in.Unit, Path: in.Path, Data: in.Data, MaxFileBytes: in.MaxFileBytes})
	b := &builder{ctx: ctx, in: in, convert: convert, texts: map[textKey]model.Value{}, nodes: []model.Node{{}}}
	if doc != nil {
		b.root = doc.Root
		if b.root == nil || b.root.Kind == parse.YAMLNull {
			b.root = &parse.YAMLValue{Kind: parse.YAMLMap}
		}
		b.build()
	}
	if b.failed != nil {
		diags = append(diags, *b.failed)
	}
	if doc == nil || b.failed != nil {
		kinds := []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
		return parse.Produced{Diagnostics: diags, Unparsed: []parse.Unparsed{{Unit: in.Unit, Path: in.Path, Kinds: kinds}}}
	}
	return parse.Produced{Nodes: b.nodes, Diagnostics: diags}
}

// fail ends the parse; the first failure is kept. The message is fixed
// text and never quotes the file.
func (b *builder) fail(code parse.Code, pos parse.YAMLPos, msg string) {
	if b.failed == nil {
		d := parse.NewDiagnostic(code, parse.Location{Unit: b.in.Unit, Path: b.in.Path, Line: pos.Line, Column: pos.Column}, msg)
		b.failed = &d
	}
}

// ok reports whether the parse goes on: no failure and budget left.
func (b *builder) ok(pos parse.YAMLPos) bool {
	if b.failed == nil && b.ctx.Err() != nil {
		b.fail(parse.CodeParseTimeout, pos, "parse wall-time budget exceeded")
	}
	return b.failed == nil
}

// common is the part every node of the file shares.
func (b *builder) common() model.Node {
	return model.Node{
		Unit: b.in.Unit, File: b.in.Path, Scope: model.ScopeProject, Client: Client,
		GitTracked: model.NewUnknown(reasonGitIndex, model.Loc{}), // the parser has no git index
	}
}

// build reads the sections under pipelines: and writes the pipeline node.
func (b *builder) build() {
	if b.root.Kind != parse.YAMLMap {
		b.fail(parse.CodeParseError, b.root.Pos, "top level is not a mapping")
		return
	}
	b.services = map[string]*parse.YAMLValue{}
	if defined := member(member(b.root, "definitions"), "services"); defined != nil {
		for _, m := range defined.Members {
			b.services[m.Name] = m.Value
		}
	}
	sections := member(b.root, "pipelines")
	if sections != nil && sections.Kind != parse.YAMLMap && sections.Kind != parse.YAMLNull {
		b.fail(parse.CodeParseError, sections.Pos, "pipelines is not a mapping")
		return
	}
	if sections != nil {
		for _, sec := range sections.Members {
			switch {
			case sec.Name == "default":
				b.pipeline(sec.Name, sec.Name, model.NewNull(pos(sec.KeyPos)), sec)
			case sec.Value.Kind != parse.YAMLMap:
				b.fail(parse.CodeParseError, sec.KeyPos, "pipeline section is not a mapping of patterns")
			default:
				for _, p := range sec.Value.Members {
					b.pipeline(sec.Name, sec.Name+"/"+p.Name, b.newString(p.Name, "", pos(p.KeyPos)), p)
				}
			}
		}
	}
	at := loc(b.root)
	triggers := model.NewList(b.triggers, at)
	if len(b.triggers) == 0 {
		triggers = model.NewUnknown(reasonNoPipeline, at)
	}
	source := b.common()
	source.Fields = []model.Member{
		{Key: "pipelines", Value: model.NewList(b.ids, at)},
		// An imported pipeline has no job in this file.
		{Key: "model_complete", Value: model.NewBool(len(b.imports) == 0, at)},
	}
	b.nodes[0] = model.CINode(source, model.KindCIPipeline, at,
		model.Member{Key: "platform", Value: str(Client)},
		model.Member{Key: "triggers", Value: triggers},
		model.Member{Key: "external_references", Value: model.NewList(b.imports, at)})
}

// trust is the trigger class of a section. A member who pushes starts
// default, branches, tags and pull-requests; a pull request from a fork
// starts nothing. A custom pipeline is started with values that its caller
// may relay from others. Any other section has no known class.
//
// The class of pull-requests rests on forks starting no run. That no
// repository or workspace setting changes this is not confirmed by the vendor
// documentation, and the file cannot show such a setting. A rule must
// therefore not take trusted on pull-requests as proof that outside
// contributors cannot reach a step.
func trust(section string) string {
	switch section {
	case "default", "branches", "tags", "pull-requests":
		return model.CITrusted
	case "custom":
		return model.CIUntrustedContributor
	}
	return ""
}

// pipeline reads one pipeline: a list of items, or an import.
func (b *builder) pipeline(section, id string, pattern model.Value, m parse.YAMLMember) {
	if !b.ok(m.KeyPos) {
		return
	}
	at := pos(m.KeyPos)
	if !b.charge(len(section)+2*len(id), at) { // the trigger and the id
		return
	}
	trigger := model.CITrigger(section, trust(section), at)
	if !slices.Contains(b.sections, section) {
		b.sections = append(b.sections, section)
		b.triggers = append(b.triggers, trigger)
	}
	b.ids = append(b.ids, model.NewString(id, "", at)) // charged above
	p := &pipeline{id: id, pattern: pattern, triggers: model.NewList([]model.Value{trigger}, at)}
	switch imp := member(m.Value, "import"); {
	case imp != nil:
		b.imports = append(b.imports, reference("import", b.scalar(imp, ""), importPin(imp),
			model.Member{Key: "pipeline", Value: b.newString(id, "", at)}))
	case m.Value.Kind == parse.YAMLSeq:
		b.items(m.Value, p, nil)
	default:
		b.fail(parse.CodeParseError, m.KeyPos, "pipeline is not a list of steps")
	}
}

// items reads the items of a pipeline, a parallel group or a stage.
func (b *builder) items(list *parse.YAMLValue, p *pipeline, stage *parse.YAMLValue) {
	for _, it := range list.Elems {
		known := false
		for _, m := range it.Members {
			inner := m.Value
			switch m.Name {
			case "step":
				b.job(m, p, stage)
			case "variables":
				b.variables(inner, p)
			case "parallel", "stage":
				if inner.Kind == parse.YAMLMap {
					inner = member(inner, "steps")
				}
				if inner == nil || inner.Kind != parse.YAMLSeq {
					b.fail(parse.CodeParseError, m.KeyPos, "parallel group or stage has no list of steps")
					return
				}
				next := stage
				if m.Name == "stage" {
					next = m.Value
				}
				b.items(inner, p, next)
			default:
				continue
			}
			known = true
		}
		if !known {
			b.fail(parse.CodeParseError, it.Pos, "pipeline item is not a step, a parallel group, a stage or variables")
		}
		if b.failed != nil {
			return
		}
	}
}

// variables records the variables of a custom pipeline. Whoever starts the
// run sets their values, so each is Unknown whatever default the file names.
// Variables that are no list, or an item without a name, leave the
// variables of the pipeline Unknown.
func (b *builder) variables(list *parse.YAMLValue, p *pipeline) {
	if list.Kind != parse.YAMLSeq {
		p.envUnknown = true
	}
	for _, v := range list.Elems {
		name := member(v, "name")
		if !isScalar(name) {
			p.envUnknown = true
			continue
		}
		p.env = append(p.env, model.Member{Key: b.key(name.Text, loc(name)), Value: model.NewUnknown(reasonAtStart, loc(name))})
	}
}

// serviceRefs returns one reference per service container of a step, with the
// image of its definition. A service whose image the file does not name, such
// as the built-in docker, or does not name in a form the parser understands
// has an Unknown target: the step never reads as one without that service.
func (b *builder) serviceRefs(list *parse.YAMLValue) []model.Value {
	if list == nil || list.Kind == parse.YAMLNull {
		return nil
	}
	names := list.Elems
	if list.Kind != parse.YAMLSeq {
		names = []*parse.YAMLValue{nil}
	}
	refs := make([]model.Value, 0, len(names))
	for _, n := range names {
		at := loc(list)
		name, target, pin := model.NewUnknown(reasonUnparsed, at), model.NewUnknown(reasonUnparsed, at), ""
		if isScalar(n) {
			at = loc(n)
			name, target = b.scalar(n, ""), model.NewUnknown(reasonSettings, at)
			image := member(b.services[n.Text], "image")
			if image != nil && image.Kind == parse.YAMLMap {
				if image = member(image, "name"); image == nil {
					target = model.NewUnknown(reasonUnparsed, at)
				}
			}
			if image != nil && image.Kind != parse.YAMLNull {
				target = b.scalar(image, "image")
				pin, _ = b.pinOf(image)
			}
		}
		refs = append(refs, reference("service", target, pin, model.Member{Key: "name", Value: name}))
	}
	return refs
}

// job writes the ci_job node of one step and the ci_step nodes of its
// script and after-script.
func (b *builder) job(m parse.YAMLMember, p *pipeline, stage *parse.YAMLValue) {
	s, at := m.Value, pos(m.KeyPos)
	if !b.ok(m.KeyPos) {
		return
	}
	if s.Kind != parse.YAMLMap {
		b.fail(parse.CodeParseError, m.KeyPos, "step is not a mapping")
		return
	}
	id := b.newString(p.id+"/"+strconv.Itoa(p.jobs), "", at)
	p.jobs++
	platform := model.Member{Key: "platform", Value: str(Client)}
	triggers := model.Member{Key: "triggers", Value: p.triggers}

	image := member(s, "image")
	if image == nil {
		image = member(b.root, "image")
	}
	imageValue := model.NewNull(at)
	var refs []model.Value
	if image != nil {
		if image.Kind == parse.YAMLMap {
			image = member(image, "name")
		}
		imageValue = model.NewUnknown(reasonUnparsed, at)
		if isScalar(image) {
			imageValue = b.scalar(image, "image")
		}
		pin, _ := b.pinOf(image)
		refs = append(refs, reference("image", imageValue, pin))
	}
	refs = append(refs, b.serviceRefs(member(s, "services"))...)

	oidc, secrets := model.NewBool(false, at), []model.Value{str("*")} // every variable of the settings reaches every step
	if v := member(s, "oidc"); v != nil {
		oidc = model.NewUnknown(reasonUnparsed, loc(v))
		if v.Kind == parse.YAMLBool {
			oidc = b.value(v, "")
		}
		// A step whose oidc value is not understood may hold the token.
		if on, known := oidc.Bool(); on || !known {
			secrets = append(secrets, str(oidcVariable))
		}
	}
	deployment := member(s, "deployment")
	if deployment == nil || deployment.Kind == parse.YAMLNull {
		deployment = member(stage, "deployment")
	}

	jobAt := len(b.nodes)
	b.nodes = append(b.nodes, model.Node{})
	index := 0
	for _, phase := range []string{"script", "after-script"} {
		lines := member(s, phase)
		if lines == nil || lines.Kind == parse.YAMLNull {
			continue
		}
		elems := lines.Elems
		if lines.Kind != parse.YAMLSeq {
			elems = []*parse.YAMLValue{lines}
		}
		for _, line := range elems {
			if !b.ok(line.Pos) {
				return
			}
			run, target, vars := model.NewNull(loc(line)), model.NewNull(loc(line)), model.NewNull(loc(line))
			var lineRefs []model.Value
			switch pipe := member(line, "pipe"); {
			case pipe != nil:
				target = b.scalar(pipe, "")
				vars = b.value(member(line, "variables"), "")
				pin, version := b.pinOf(pipe)
				lineRefs = append(lineRefs, reference("pipe", target, pin, model.Member{Key: "version", Value: version}))
			case isScalar(line):
				run = b.scalar(line, "")
			default:
				run = model.NewUnknown(reasonUnparsed, loc(line))
			}
			refs = append(refs, lineRefs...)
			source := b.common()
			source.Fields = []model.Member{
				{Key: "job", Value: id},
				{Key: "phase", Value: str(phase)},
				{Key: "index", Value: model.NewInt(int64(index), loc(line))},
				{Key: "run", Value: run},
				{Key: "pipe", Value: target},
				{Key: "pipe_variables", Value: vars},
			}
			b.nodes = append(b.nodes, model.CINode(source, model.KindCIStep, loc(line), platform, triggers,
				model.Member{Key: "external_references", Value: model.NewList(lineRefs, loc(line))}))
			index++
		}
	}

	env := newMap(slices.Clone(p.env), at)
	if p.envUnknown {
		env = model.NewUnknown(reasonUnparsed, at)
	}
	source := b.common()
	source.Fields = []model.Member{
		{Key: "id", Value: id},
		{Key: "pipeline", Value: b.newString(p.id, "", at)},
		{Key: "pattern", Value: p.pattern},
		{Key: "name", Value: b.scalar(member(s, "name"), "")},
		{Key: "stage", Value: b.scalar(member(stage, "name"), "")},
		{Key: "deployment", Value: b.scalar(deployment, "")},
		{Key: "oidc", Value: oidc},
		{Key: "step_trigger", Value: b.scalar(member(s, "trigger"), "")},
		{Key: "runs_on", Value: b.value(member(s, "runs-on"), "")},
	}
	b.nodes[jobAt] = model.CINode(source, model.KindCIJob, at, platform, triggers,
		model.Member{Key: "reachable_secrets", Value: model.NewList(secrets, at)},
		model.Member{Key: "reachable_variables", Value: model.NewMap([]model.Member{
			{Key: "env", Value: env}, {Key: "vars", Value: model.NewUnknown(reasonSettings, at)},
		}, at)},
		model.Member{Key: "token_scope", Value: model.NewUnknown(reasonSettings, at)},
		model.Member{Key: "image", Value: imageValue},
		model.Member{Key: "external_references", Value: model.NewList(refs, at)},
		model.Member{Key: "agent_steps", Value: model.NewUnknown(reasonAgents, at)})
}
