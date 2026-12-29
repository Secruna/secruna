// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// The reasons of Unknown values. What a file does not hold (which settings
// variables exist, the scope of the job token) is Unknown, never empty.
const (
	reasonUnparsed     = "input_unparsed"
	reasonGitIndex     = "git_index_unavailable"
	reasonSettings     = "ci_settings_not_in_file"
	reasonTrigger      = "ci_trigger_not_derived"
	reasonAgents       = "ci_agent_steps_not_modelled"
	reasonUnresolved   = "ci_external_unresolved"
	reasonReference    = "ci_reference_tag_unresolved"
	reasonRunSteps     = "ci_run_steps_not_modelled"
	reasonMatrix       = "ci_matrix_value"
	triggerMR          = "merge_request_event"
	forkVariablePrefix = "CI_MERGE_REQUEST_SOURCE_PROJECT_"
)

// reserved are the top-level keywords that are not jobs.
func reserved() []string {
	return []string{
		"default", "include", "stages", "variables", "workflow", "image", "services",
		"before_script", "after_script", "cache", "spec", "types",
	}
}

// reference is a CI reference with its resolution state: resolved is true
// only for a local include that was read; reason says why it was not.
func reference(kind string, target model.Value, pin string, resolved bool, reason string, extra ...model.Member) model.Value {
	members := model.CIReference(kind, target, pin).Members()
	members = append(members, model.Member{Key: "resolved", Value: model.NewBool(resolved, target.Loc())})
	if reason != "" {
		members = append(members, model.Member{Key: "reason", Value: str(reason)})
	}
	return model.NewMap(append(members, extra...), target.Loc())
}

// imageReference classifies an image name: a digest, a tag other than
// latest, or no pin; a name with a variable has an Unknown pin.
func (l *loader) imageReference(kind string, v *parse.YAMLValue) model.Value {
	if v != nil && v.Kind == parse.YAMLMap {
		v = member(v, "name")
	}
	name := ""
	if v != nil {
		name = v.Text
	}
	pin := model.CIPinNone
	if v != nil && v.Kind == parse.YAMLSeq { // a !reference tag
		pin = ""
	}
	digest, hasDigest := afterLast(name, "@sha256:")
	switch tag := name[strings.LastIndex(name, "/")+1:]; {
	case strings.Contains(name, "$"):
		pin = ""
	case hasDigest && isHex(digest, 64):
		pin = model.CIPinDigest
	case strings.Contains(tag, ":") && !strings.HasSuffix(tag, ":latest") && !hasDigest:
		pin = model.CIPinExactVersion
	}
	return reference(kind, l.scalar(v, ""), pin, false, "external")
}

// mentions reports whether the conditions name a merge request pipeline
// (mr) and whether they name a variable that tells a fork apart (fork).
// Conditions are not evaluated: a negated or excluding condition counts.
func (l *loader) mentions(vs ...*parse.YAMLValue) (mr, fork bool) {
	for _, v := range vs {
		if v == nil || !l.spend(1) {
			continue
		}
		if strings.Contains(v.Text, triggerMR) || v.Text == "merge_requests" {
			mr = true
		}
		if strings.Contains(v.Text, forkVariablePrefix) {
			mr, fork = true, true
		}
		for _, m := range v.Members {
			a, b := l.mentions(m.Value)
			mr, fork = mr || a, fork || b
		}
		a, b := l.mentions(v.Elems...)
		mr, fork = mr || a, fork || b
	}
	return mr, fork
}

// triggers is the trigger class of a job or pipeline. A merge request
// pipeline can run the configuration of a fork, so it has the class fork;
// every other trigger set is not derived from the file and is Unknown.
func triggers(mr bool, at model.Loc) model.Value {
	if !mr {
		return model.NewUnknown(reasonTrigger, at)
	}
	return model.NewList([]model.Value{model.CITrigger(triggerMR, model.CIFork, at)}, at)
}

// first returns the first value that is set: the job's, then that of
// default:, then the top-level one.
func first(name string, maps ...*parse.YAMLValue) *parse.YAMLValue {
	for _, m := range maps {
		if v := member(m, name); v != nil {
			return v
		}
	}
	return nil
}

type step struct {
	phase string
	file  string
	run   model.Value
	at    model.Loc
}

// lines flattens a script into one step per line. Nested lists come from
// anchors; a !reference tag is not expanded and gives an Unknown line.
func (l *loader) lines(v *parse.YAMLValue, phase, file string, out []step) []step {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
	case isReference(v):
		out = append(out, step{phase, file, model.NewUnknown(reasonReference, loc(v)), loc(v)})
	case v.Kind == parse.YAMLSeq:
		for _, e := range v.Elems {
			out = l.lines(e, phase, file, out)
		}
	default:
		out = append(out, step{phase, file, l.scalar(v, ""), loc(v)})
	}
	return out
}

// isReference reports whether v is a tag such as !reference, which is not
// expanded.
func isReference(v *parse.YAMLValue) bool {
	return v != nil && strings.HasPrefix(v.Tag, "!") && !strings.HasPrefix(v.Tag, "!!")
}

// isInput reports whether v is a text with an input ($[[ inputs.x ]]), which
// is not interpolated.
func isInput(v *parse.YAMLValue) bool {
	return v != nil && v.Kind == parse.YAMLString && strings.Contains(v.Text, "$[[")
}

// referenced returns the entries from which the maps take a whole key by a
// !reference tag, and the inputs that stand for a whole list or mapping. The
// scripts are left out, since lines gives them an Unknown step, and so are the
// conditions, which leave the triggers Unknown.
func referenced(maps ...*parse.YAMLValue) []string {
	var out []string
	for _, m := range maps {
		for _, key := range []string{"default", "inherit", "image", "services", "variables", "secrets", "id_tokens", "hooks", "parallel", "matrix"} {
			v := member(m, key)
			// An input in image: or parallel: is a name or a number.
			if isReference(v) || isInput(v) && key != "image" && key != "parallel" {
				out = append(out, slices.Concat(names(v), []string{""})[0])
			}
		}
	}
	return out
}

// steps returns the steps of a job: the hook before the sources are fetched,
// the three scripts in the order in which they run, then run:.
func (l *loader) steps(job, def, top *parse.YAMLValue, file string) []step {
	fileOf := func(v *parse.YAMLValue) string {
		if f, ok := l.fileOf[v]; ok {
			return f
		}
		return file
	}
	const preGet = "pre_get_sources_script"
	v := member(first("hooks", job, def), preGet)
	steps := l.lines(v, preGet, fileOf(v), nil)
	for _, phase := range []string{"before_script", "script", "after_script"} {
		v := member(job, phase)
		if v == nil && phase != "script" {
			v = first(phase, def, top)
		}
		steps = l.lines(v, phase, fileOf(v), steps)
	}
	// The commands of run: are not modelled: one Unknown step stands for them.
	if v := member(job, "run"); v != nil && v.Kind != parse.YAMLNull {
		steps = append(steps, step{"run", fileOf(v), model.NewUnknown(reasonRunSteps, loc(v)), loc(v)})
	}
	return steps
}

// matrix returns the variables of parallel:matrix that env does not declare.
// Each generated job has another value, so the value is Unknown.
func (l *loader) matrix(job *parse.YAMLValue, env []model.Member) []model.Member {
	entries := member(member(job, "parallel"), "matrix")
	if entries == nil {
		return nil
	}
	seen := make(map[string]bool, len(env))
	for _, m := range env {
		seen[m.Key] = true
	}
	var out []model.Member
	for _, e := range entries.Elems {
		if !l.spend(1 + len(e.Members)) {
			break
		}
		for _, m := range e.Members {
			if !seen[m.Name] {
				seen[m.Name] = true
				out = append(out, model.Member{Key: m.Name, Value: model.NewUnknown(reasonMatrix, loc(m.Value))})
			}
		}
	}
	return out
}

// trigger returns the references of a trigger: value of file. child is true
// when it starts a child pipeline, whose jobs belong to this pipeline and
// are not modelled, or when its form is not known.
func (l *loader) trigger(v *parse.YAMLValue, file string) (refs []model.Value, child bool) {
	if v == nil {
		return nil, false
	}
	from := model.Member{Key: "file", Value: str(file)}
	invalid := reference("downstream", model.NewUnknown(reasonUnparsed, loc(v)), "", false, "invalid", from)
	project, include := v, member(v, "include")
	if v.Kind == parse.YAMLMap {
		project = member(v, "project")
	}
	if include == nil {
		if project == nil || project.Kind != parse.YAMLString {
			return []model.Value{invalid}, true
		}
		return []model.Value{reference("downstream", l.scalar(project, ""), model.CIPinNone, false, "external",
			from, model.Member{Key: "ref", Value: l.scalar(member(v, "branch"), "")})}, false
	}
	entries := []*parse.YAMLValue{include}
	if include.Kind == parse.YAMLSeq && len(include.Elems) > 0 {
		entries = include.Elems
	}
	for _, e := range entries {
		if !l.spend(referenceWork) {
			break
		}
		if t := localTarget(e); t != nil {
			refs = append(refs, reference("local", l.scalar(t, ""), model.CIPinCommit, false, "child_pipeline", from))
		} else if t := member(e, "artifact"); t != nil {
			refs = append(refs, reference("artifact", l.scalar(t, ""), model.CIPinNone, false, "generated", from))
		} else if ext, ok := l.external(e, file); ok {
			refs = append(refs, ext...)
		} else {
			refs = append(refs, invalid)
		}
	}
	return refs, true
}

// build returns the nodes of the merged pipeline: the pipeline, then each
// job followed by its steps, in document order.
func (l *loader) build(root *parse.YAMLValue) []model.Node {
	common := model.Node{
		Unit: l.in.Unit, File: l.in.Path, Scope: model.ScopeProject, Client: Client,
		GitTracked: model.NewUnknown(reasonGitIndex, model.Loc{}), // the parser has no git index
	}
	platform := model.Member{Key: "platform", Value: str(Client)}
	top := filter(root, func(name string) bool {
		return slices.Contains([]string{"default", "variables", "image", "services", "before_script", "after_script"}, name)
	})
	wfMR, wfFork := l.mentions(member(member(root, "workflow"), "rules"))
	r := newResolver(l, root)
	anyMR := wfMR
	children := false // a job starts a child pipeline
	nodes := []model.Node{{}}
	for _, m := range root.Members {
		if strings.HasPrefix(m.Name, ".") || slices.Contains(reserved(), m.Name) {
			continue
		}
		if l.ctx.Err() != nil {
			l.fail(l.diag(parse.CodeParseTimeout, l.in.Path, m.KeyPos, "parse wall-time budget exceeded"))
		}
		if m.Value.Kind != parse.YAMLMap {
			l.fail(l.diag(parse.CodeParseError, l.fileOf[m.Value], m.KeyPos, "job is not a mapping"))
		}
		e := r.resolve(m.Name, 0)
		if l.failed != nil {
			return nil
		}
		job, at := e.job, model.Loc{Line: m.KeyPos.Line, Col: m.KeyPos.Column}
		id := model.NewString(m.Name, "", at)
		file := l.fileOf[job]
		def, top, unread := l.inherited(job, top)
		missing := slices.Concat(e.missing, unread, referenced(def, top, job, member(job, "parallel")))
		slices.Sort(missing)
		missing = slices.Compact(missing)
		downstream, child := l.trigger(member(job, "trigger"), file)
		children = children || child
		complete := l.complete && len(missing) == 0 && !child
		mr, fork := l.mentions(member(job, "rules"), member(job, "only"), member(job, "except"))
		mr, fork = mr || wfMR, fork || wfFork
		anyMR = anyMR || mr
		trig := model.Member{Key: "triggers", Value: triggers(mr, at)}

		image := first("image", job, def, top)
		imageValue := l.scalar(image, "image")
		if image != nil && image.Kind == parse.YAMLMap {
			imageValue = l.scalar(member(image, "name"), "image")
		}
		var refs []model.Value
		switch {
		case image != nil:
			refs = append(refs, l.imageReference("image", image))
		case !complete:
			imageValue = model.NewUnknown(reasonUnresolved, at)
		}
		if services := first("services", job, def, top); isReference(services) || isInput(services) {
			refs = append(refs, l.imageReference("service", services))
		} else if services != nil {
			l.spend(len(services.Elems))
			for _, s := range services.Elems {
				refs = append(refs, l.imageReference("service", s))
			}
		}
		refs = append(refs, downstream...)
		var env []model.Member
		for _, vars := range []*parse.YAMLValue{member(top, "variables"), member(job, "variables")} {
			if vars == nil || !l.spend(len(vars.Members)) {
				continue
			}
			for _, v := range vars.Members {
				value := v.Value
				if value.Kind == parse.YAMLMap {
					value = member(value, "value")
				}
				env = append(env, model.Member{Key: v.Name, Value: l.scalar(value, v.Name)})
			}
		}
		env = append(env, l.matrix(job, env)...)
		secrets := []string{"*"} // the settings variables every job receives
		for _, s := range []*parse.YAMLValue{member(job, "secrets"), first("id_tokens", job, def)} {
			if s != nil && l.spend(len(s.Members)) {
				for _, mb := range s.Members {
					secrets = append(secrets, mb.Name)
				}
			}
		}
		slices.Sort(secrets)
		list := func(ss []string) model.Value {
			vs := make([]model.Value, len(ss))
			for i, s := range ss {
				vs[i] = l.name(s)
			}
			return model.NewList(vs, at)
		}
		source := common
		source.File = file
		source.Fields = []model.Member{
			{Key: "id", Value: id},
			{Key: "stage", Value: l.scalar(member(job, "stage"), "")},
			{Key: "extends", Value: list(names(member(job, "extends")))},
			{Key: "extends_unresolved", Value: list(missing)},
			{Key: "model_complete", Value: model.NewBool(complete, at)},
			{Key: "fork_condition", Value: model.NewBool(fork, at)},
		}
		nodes = append(nodes, model.CINode(source, model.KindCIJob, at, platform, trig,
			model.Member{Key: "reachable_secrets", Value: list(slices.Compact(secrets))},
			model.Member{Key: "reachable_variables", Value: model.NewMap([]model.Member{
				{Key: "env", Value: model.NewMap(env, at)}, {Key: "vars", Value: model.NewUnknown(reasonSettings, at)},
			}, at)},
			model.Member{Key: "token_scope", Value: model.NewUnknown(reasonSettings, at)},
			model.Member{Key: "image", Value: imageValue},
			model.Member{Key: "external_references", Value: model.NewList(refs, at)},
			model.Member{Key: "agent_steps", Value: model.NewUnknown(reasonAgents, at)}))

		for i, s := range l.steps(job, def, top, file) {
			source := common
			source.File = s.file
			source.Fields = []model.Member{
				{Key: "job", Value: id},
				{Key: "phase", Value: l.name(s.phase)},
				{Key: "index", Value: model.NewInt(int64(i), s.at)},
				{Key: "run", Value: s.run},
			}
			nodes = append(nodes, model.CINode(source, model.KindCIStep, s.at, platform, trig))
		}
		if len(nodes) > parse.MaxModelNodes {
			l.fail(l.diag(parse.CodeModelLimitExceeded, l.in.Path, m.KeyPos, "the pipeline has too many jobs and steps"))
			return nil
		}
	}
	at := loc(root)
	external := slices.DeleteFunc(slices.Clone(l.includes), func(v model.Value) bool {
		kind, _ := v.Get("kind")
		s, _ := kind.Str()
		return s == "local"
	})
	common.Fields = []model.Member{
		{Key: "includes", Value: model.NewList(l.includes, at)},
		{Key: "model_complete", Value: model.NewBool(l.complete && !children, at)},
	}
	nodes[0] = model.CINode(common, model.KindCIPipeline, at, platform,
		model.Member{Key: "triggers", Value: triggers(anyMR, at)},
		model.Member{Key: "external_references", Value: model.NewList(external, at)})
	return nodes
}
