// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cicircleci

import (
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// use is one run of a job: an entry of a workflow, or a job definition that no workflow names (workflow is ""
// then). params is the mapping of the entry, nil for a bare name; implicit marks the job that runs without a workflow.
type use struct {
	workflow, name string
	params         *parse.YAMLValue
	at             parse.YAMLPos
	facts          facts
	implicit       bool
}

// job is one ci_job node in the making, with its steps.
type job struct {
	use      use
	id       string
	kind     string // job, approval, orb or missing
	executor model.Value
	execType string
	class    model.Value
	image    model.Value
	env      []model.Member
	refs     []model.Value
	steps    []step
	triggers model.Value
	// complete is false once something the job runs is not in the file.
	complete bool
}

type step struct {
	kind            string // run, builtin, command, orb_command or unknown
	uses, name, run model.Value
	env, via        model.Value
	conditional     bool
	refs            []model.Value
	at              model.Loc
}

// builtins are the steps CircleCI itself defines, besides run, when and unless.
func builtins() []string {
	return []string{
		"checkout", "setup_remote_docker", "save_cache", "restore_cache", "store_artifacts",
		"store_test_results", "persist_to_workspace", "attach_workspace", "add_ssh_keys",
	}
}

// job reads one use of a job: its executor, environment and steps when the
// file defines it, an unresolved reference when an orb does or nothing does.
func (l *loader) job(u use) {
	if !l.spend(u.at) {
		return
	}
	at := model.Loc{Line: u.at.Line, Col: u.at.Column}
	j := &job{
		use: u, id: u.name, kind: "job", complete: true, execType: "unknown",
		executor: model.NewNull(at), class: model.NewNull(at), image: model.NewUnknown(reasonUnresolved, at),
	}
	if n := member(u.params, "name"); isScalar(n) {
		j.id = n.Text
	}
	switch {
	case u.workflow == "" && u.implicit:
		j.triggers = model.NewList([]model.Value{l.trigger("push", "", at)}, at)
	case u.workflow == "":
		j.triggers = model.NewList(nil, at)
	default:
		j.triggers = l.jobTriggers(u.facts, member(u.params, "filters"), at)
	}
	// pre-steps and post-steps of the entry run around the steps of the job.
	l.steps(member(u.params, "pre-steps"), j, nil, false)
	defer func() {
		if l.steps(member(u.params, "post-steps"), j, nil, false); l.failed == nil {
			l.jobs = append(l.jobs, j)
			l.usedDefs[u.name] = l.usedDefs[u.name] || u.workflow != ""
		}
	}()
	def := l.defs[u.name]
	switch {
	case textOf(member(u.params, "type")) == "approval":
		j.kind, j.execType, j.image = "approval", "none", model.NewNull(at)
	case strings.Contains(u.name, "/"):
		j.kind, j.complete = "orb", false
		j.refs = append(append(j.refs, l.orbRef("orb_job", u.name, at)), l.continuation(u.params)...)
	case def == nil:
		j.kind, j.complete = "missing", false
		j.refs = append(j.refs, reference("job", l.name(u.name, at), "", "not_found"))
	case def.Kind != parse.YAMLMap:
		l.fail(parse.CodeParseError, u.at, "job is not a mapping")
	default:
		l.define(j, def)
	}
}

// define fills a job from its definition: the executor (inline, or an entry
// of executors), the images, the environment and the expanded steps.
func (l *loader) define(j *job, def *parse.YAMLValue) {
	src := def
	if ex := member(def, "executor"); ex != nil {
		name := ex
		if ex.Kind == parse.YAMLMap {
			name = member(ex, "name")
		}
		j.executor, src = l.scalar(name, ""), l.executors[textOf(name)]
		switch {
		case strings.Contains(textOf(name), "/"):
			j.execType, j.complete, src = "orb", false, nil
			j.refs = append(j.refs, l.orbRef("orb_executor", name.Text, loc(name)))
		case src == nil || src.Kind != parse.YAMLMap:
			j.complete, src = false, nil
			j.refs = append(j.refs, reference("executor", j.executor, "", "not_found"))
		}
	}
	docker, machine := member(src, "docker"), member(src, "machine")
	switch {
	case src == nil:
	case docker != nil:
		// Without a first image that is a plain name the image is Unknown.
		j.execType, j.image = "docker", model.NewUnknown(reasonUnparsed, loc(docker))
		j.complete = j.complete && docker.Kind == parse.YAMLSeq && len(docker.Elems) > 0
		for i, c := range docker.Elems {
			image, kind := member(c, "image"), "service"
			if !isScalar(image) {
				j.complete = false
				continue
			}
			if i == 0 {
				j.image, kind = l.scalar(image, ""), "image"
			}
			j.refs = append(j.refs, reference(kind, l.scalar(image, ""), imagePin(image.Text), "external"))
		}
	case machine != nil && machine.Kind != parse.YAMLMap && machine.Kind != parse.YAMLBool:
		// A machine given by a template names an image the file does not show.
		j.execType, j.image, j.complete = "machine", model.NewUnknown(reasonUnparsed, loc(machine)), false
	case machine != nil:
		j.execType, j.image = "machine", l.scalar(member(machine, "image"), "")
		if image := member(machine, "image"); isScalar(image) {
			j.refs = append(j.refs, reference("image", j.image, imagePin(image.Text), "external"))
		}
	case member(src, "macos") != nil:
		j.execType, j.image = "macos", model.NewNull(loc(src))
	default:
		j.image = model.NewUnknown(reasonUnparsed, loc(src))
	}
	// The environment of the executor first: the job's own value wins.
	sources := []*parse.YAMLValue{def}
	if src != nil && src != def {
		sources = []*parse.YAMLValue{src, def}
	}
	for _, from := range sources {
		j.env = append(j.env, l.envMembers(member(from, "environment"))...)
		if c := member(from, "resource_class"); c != nil {
			j.class = l.scalar(c, "")
		}
	}
	l.steps(member(def, "steps"), j, nil, false)
}

func (l *loader) envMembers(v *parse.YAMLValue) []model.Member {
	if v == nil || v.Kind != parse.YAMLMap {
		return nil
	}
	out := make([]model.Member, 0, len(v.Members))
	for _, m := range v.Members {
		out = append(out, model.Member{Key: m.Name, Value: l.scalar(m.Value, m.Name)})
	}
	return out
}

// imagePin classifies an image name: a digest, a tag that is not a moving
// one, or no pin; a name with a template or a variable has an Unknown pin.
func imagePin(name string) string {
	i := strings.LastIndex(name, "@sha256:")
	tag := name[strings.LastIndex(name, "/")+1:]
	_, tagName, hasTag := strings.Cut(tag, ":")
	switch {
	case strings.Contains(name, "<<") || strings.Contains(name, "$"):
		return ""
	case i >= 0 && len(name)-i == 8+64 && strings.Trim(name[i+8:], "0123456789abcdef") == "":
		return model.CIPinDigest
	case i < 0 && hasTag && tagName != "" && !slices.Contains([]string{"latest", "current", "edge", "default"}, tagName):
		return model.CIPinExactVersion
	}
	return model.CIPinNone
}

// steps expands a list of steps into j. stack holds the inline commands
// being expanded, the outermost first.
func (l *loader) steps(v *parse.YAMLValue, j *job, stack []string, conditional bool) {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
	case v.Kind != parse.YAMLSeq:
		// Steps given as a template or in another shape are not known.
		l.add(j, step{kind: "unknown", run: model.NewUnknown(reasonUnparsed, loc(v)), at: loc(v), conditional: conditional}, stack)
		j.complete = false
	default:
		for _, e := range v.Elems {
			if !l.spend(e.Pos) {
				return
			}
			l.step(e, j, stack, conditional)
		}
	}
}

// add appends a step to j. via names the inline commands it came through;
// its length counts against the text budget, since every step repeats it.
func (l *loader) add(j *job, s step, stack []string) {
	n := len(stack)
	for _, name := range stack {
		n += len(name)
	}
	switch {
	case len(stack) == 0:
	case l.oversize(n, s.at):
		s.via = model.NewUnknown(reasonTruncated, s.at)
	default:
		s.via = l.name(strings.Join(stack, ">"), s.at)
	}
	j.refs = append(j.refs, s.refs...)
	j.steps = append(j.steps, s)
}

// step reads one step: a name, or a mapping of one name to its arguments.
func (l *loader) step(e *parse.YAMLValue, j *job, stack []string, conditional bool) {
	s := step{at: loc(e), conditional: conditional}
	name, arg := textOf(e), (*parse.YAMLValue)(nil)
	if e.Kind == parse.YAMLMap && len(e.Members) == 1 {
		name, arg = e.Members[0].Name, e.Members[0].Value
	}
	unresolved := func(reason string) {
		s.kind, s.uses, j.complete = "command", l.name(name, s.at), false
		s.refs = []model.Value{reference("command", s.uses, "", reason)}
	}
	command := l.commands[name]
	switch {
	case e.Kind != parse.YAMLString && arg == nil:
		s.kind, s.run, j.complete = "unknown", model.NewUnknown(reasonUnparsed, s.at), false
	case name == "run":
		s.kind = "run"
		text := arg
		if arg != nil && arg.Kind == parse.YAMLMap {
			text = member(arg, "command")
			s.name, s.env = l.scalar(member(arg, "name"), ""), model.NewMap(l.envMembers(member(arg, "environment")), s.at)
		}
		if s.run = l.scalar(text, ""); !isScalar(text) {
			s.run, j.complete = model.NewUnknown(reasonUnparsed, s.at), false
		}
	case (name == "when" || name == "unless") && (arg == nil || arg.Kind != parse.YAMLMap):
		s.kind, s.run, s.conditional, j.complete = "unknown", model.NewUnknown(reasonUnparsed, s.at), true, false
	case name == "when" || name == "unless":
		// The condition is not evaluated: the steps below it may run.
		l.steps(member(arg, "steps"), j, stack, true)
		return
	case slices.Contains(builtins(), name):
		s.kind, s.uses = "builtin", str(name)
	case strings.Contains(name, "/"):
		s.kind, s.uses, j.complete = "orb_command", l.name(name, s.at), false
		s.refs = append([]model.Value{l.orbRef("orb_command", name, s.at)}, l.continuation(arg)...)
	case command == nil || command.Kind != parse.YAMLMap:
		unresolved("not_found")
	case slices.Contains(stack, name):
		unresolved("cycle")
	case len(stack) >= maxCommandDepth:
		unresolved("depth")
	default:
		l.steps(member(command, "steps"), j, append(slices.Clip(stack), name), conditional)
		return
	}
	l.add(j, s, stack)
}

// orNull replaces the zero Value, which is Unknown, by null.
func orNull(v model.Value, at model.Loc) model.Value {
	if v.IsUnknown() && v.UnknownReason() == "" {
		return model.NewNull(at)
	}
	return v
}

// emit appends the ci_job node of j and one ci_step node per step.
func (l *loader) emit(j *job, nodes []model.Node, common model.Node, platform model.Member) []model.Node {
	at := model.Loc{Line: j.use.at.Line, Col: j.use.at.Column}
	id, workflow := l.name(j.id, at), model.NewNull(at)
	if j.use.workflow != "" {
		workflow = l.name(j.use.workflow, at)
	}
	if l.failed != nil {
		return nodes
	}
	triggers := model.Member{Key: "triggers", Value: j.triggers}
	source := common
	source.Fields = []model.Member{
		{Key: "id", Value: id},
		{Key: "workflow", Value: workflow},
		{Key: "job", Value: l.name(j.use.name, at)},
		{Key: "job_type", Value: str(j.kind)},
		{Key: "contexts", Value: l.list(member(j.use.params, "context"))},
		{Key: "requires", Value: l.list(member(j.use.params, "requires"))},
		{Key: "filters", Value: l.value(member(j.use.params, "filters"))},
		{Key: "conditional", Value: model.NewBool(j.use.facts.conditional, at)},
		{Key: "executor", Value: j.executor},
		{Key: "executor_type", Value: str(j.execType)},
		{Key: "resource_class", Value: j.class},
		{Key: "model_complete", Value: model.NewBool(j.complete, at)},
	}
	nodes = append(nodes, model.CINode(source, model.KindCIJob, at, platform, triggers,
		// Project variables reach every job and are not in the file.
		model.Member{Key: "reachable_secrets", Value: model.NewList([]model.Value{str("*")}, at)},
		model.Member{Key: "reachable_variables", Value: model.NewMap([]model.Member{
			{Key: "env", Value: model.NewMap(j.env, at)}, {Key: "vars", Value: model.NewUnknown(reasonSettings, at)},
		}, at)},
		model.Member{Key: "token_scope", Value: model.NewUnknown(reasonSettings, at)},
		model.Member{Key: "image", Value: j.image},
		model.Member{Key: "external_references", Value: model.NewList(j.refs, at)},
		model.Member{Key: "agent_steps", Value: model.NewUnknown(reasonAgents, at)}))
	for i, s := range j.steps {
		env := s.env
		if env.Kind() != model.KindMap {
			env = model.NewMap(nil, s.at)
		}
		source.Fields = []model.Member{
			{Key: "job", Value: id},
			{Key: "workflow", Value: workflow},
			{Key: "index", Value: model.NewInt(int64(i), s.at)},
			{Key: "type", Value: str(s.kind)},
			{Key: "uses", Value: orNull(s.uses, s.at)},
			{Key: "name", Value: orNull(s.name, s.at)},
			{Key: "run", Value: orNull(s.run, s.at)},
			{Key: "via", Value: orNull(s.via, s.at)},
			{Key: "conditional", Value: model.NewBool(s.conditional, s.at)},
			{Key: "env", Value: env},
		}
		nodes = append(nodes, model.CINode(source, model.KindCIStep, s.at, platform, triggers,
			model.Member{Key: "external_references", Value: model.NewList(s.refs, s.at)}))
	}
	return nodes
}
