// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cicircleci

import (
	"context"
	"path"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// Client is the client and platform name of CircleCI nodes.
const Client = "circleci"

const (
	// maxNodes bounds the jobs and steps of one file after inline commands are expanded (no exponential expansion).
	maxNodes = 10_000
	// maxCommandDepth is the deepest chain of inline commands that is expanded.
	maxCommandDepth = 16
	// maxTextBytes bounds the text converted into model values (each is checked for credentials): as much as the
	// largest file holds. Only a file that repeats a long text through aliases reaches it.
	maxTextBytes = parse.MaxFileBytes
)

// The reasons of Unknown values. What the file does not hold (project
// variables, the content of a context, a token) is Unknown, never empty.
const (
	reasonUnparsed   = "input_unparsed"
	reasonGitIndex   = "git_index_unavailable"
	reasonSettings   = "ci_settings_not_in_file"
	reasonAgents     = "ci_agent_steps_not_modelled"
	reasonUnresolved = "ci_external_unresolved"
	reasonTruncated  = "value_truncated"
)

// Input is one CircleCI configuration file. The parser reads these bytes
// and nothing else.
type Input struct {
	// Unit is the unit id; Path the unit-relative path of the file.
	Unit, Path string
	// Data is the content; MaxFileBytes the configured size limit (zero: default).
	Data         []byte
	MaxFileBytes int64
	// ReadFile is the reader of the unit that the parsers of the other CI
	// systems use for local includes. It is never called: a continuation
	// configuration is a file of its own when discovery finds it, and orbs
	// are recorded as unresolved.
	ReadFile func(ctx context.Context, path string, limit int64) ([]byte, error)
}

// orb is one entry of orbs: with its reference and what a use of it inherits.
type orb struct {
	ref         model.Value
	pin, reason string
}

type loader struct {
	ctx context.Context //nolint:containedctx // one parse, as the YAML builder of the parent package
	in  Input
	// The members of the top-level mappings of those names, by name.
	commands, executors, defs map[string]*parse.YAMLValue
	// values holds every scalar already converted: a job used often costs once.
	values map[*parse.YAMLValue]model.Value
	orbs   map[string]orb
	jobs   []*job
	// usedDefs holds the job names that a workflow runs.
	usedDefs map[string]bool
	// branchTrusts caches the trust of a branch filter; filterWork counts the
	// instructions its searches visited.
	branchTrusts map[string]string
	filterWork   int
	// continuations are the configurations a setup workflow continues with.
	continuations []model.Value
	// triggers is the union of the triggers of every job, in first-seen order.
	triggers []model.Value
	seen     map[string]bool
	// work counts jobs and steps, bytes the converted text.
	work, bytes int
	// failed ends the parse without nodes; truncated warns of a value too long.
	failed, truncated *parse.Diagnostic
}

// Parse builds the CI nodes of one configuration file: a ci_pipeline node, then each job a workflow runs followed by
// its steps. A file that does not parse, or that exceeds a limit, yields a diagnostic, no node and an Unparsed record.
func Parse(ctx context.Context, in Input) parse.Produced {
	return parseWithin(ctx, in, parse.WithParseBudget)
}

// parseWithin is Parse with the constructor of the wall-time budget as a parameter.
func parseWithin(ctx context.Context, in Input, budget func(context.Context) (context.Context, context.CancelFunc)) parse.Produced {
	ctx, cancel := budget(ctx)
	defer cancel()
	doc, diags := parse.YAML(ctx, parse.Input{Unit: in.Unit, Path: in.Path, Data: in.Data, MaxFileBytes: in.MaxFileBytes})
	l := &loader{ctx: ctx, in: in, orbs: map[string]orb{}, seen: map[string]bool{}, usedDefs: map[string]bool{}, branchTrusts: map[string]string{}, values: map[*parse.YAMLValue]model.Value{}}
	var nodes []model.Node
	if doc != nil {
		nodes = l.build(doc.Root)
	}
	if l.failed != nil {
		diags = append(diags, *l.failed)
	} else if l.truncated != nil {
		diags = append(diags, *l.truncated)
	}
	if doc == nil || l.failed != nil {
		kinds := []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
		return parse.Produced{Diagnostics: diags, Unparsed: []parse.Unparsed{{Unit: in.Unit, Path: in.Path, Kinds: kinds}}}
	}
	return parse.Produced{Nodes: nodes, Diagnostics: diags}
}

// fail ends the parse of the file; the first failure is kept. The message
// is a fixed text and never holds content of the file.
func (l *loader) fail(code parse.Code, at parse.YAMLPos, msg string) {
	if l.failed == nil {
		d := parse.NewDiagnostic(code, parse.Location{Unit: l.in.Unit, Path: l.in.Path, Line: at.Line, Column: at.Column}, msg)
		l.failed = &d
	}
}

// spend counts one job or step; false when the node or time budget is spent.
func (l *loader) spend(at parse.YAMLPos) bool {
	if l.work++; l.work > maxNodes {
		l.fail(parse.CodeModelLimitExceeded, at, "the pipeline expands to too many jobs and steps")
	}
	if l.ctx.Err() != nil {
		l.fail(parse.CodeParseTimeout, at, "parse wall-time budget exceeded")
	}
	return l.failed == nil
}

// charge counts n bytes of text to convert; false when that budget is spent.
func (l *loader) charge(n int, at model.Loc) bool {
	if l.bytes += n; l.failed == nil && l.bytes > maxTextBytes {
		l.fail(parse.CodeModelLimitExceeded, parse.YAMLPos{Line: at.Line, Column: at.Col}, "the pipeline repeats too much text")
	}
	return l.failed == nil
}

// index returns the members of a mapping by name; the last occurrence wins.
func index(v *parse.YAMLValue) map[string]*parse.YAMLValue {
	out := map[string]*parse.YAMLValue{}
	if v != nil {
		for _, m := range v.Members {
			out[m.Name] = m.Value
		}
	}
	return out
}

func member(v *parse.YAMLValue, name string) *parse.YAMLValue {
	if v == nil || v.Kind != parse.YAMLMap {
		return nil
	}
	// The last occurrence wins, as for a repeated YAML key.
	for i := len(v.Members) - 1; i >= 0; i-- {
		if v.Members[i].Name == name {
			return v.Members[i].Value
		}
	}
	return nil
}

func isScalar(v *parse.YAMLValue) bool {
	return v != nil && v.Kind != parse.YAMLMap && v.Kind != parse.YAMLSeq && v.Kind != parse.YAMLNull
}

func loc(v *parse.YAMLValue) model.Loc {
	if v == nil {
		return model.Loc{}
	}
	return model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
}

func str(s string) model.Value { return model.NewString(s, "", model.Loc{}) }

// name converts a key or a name of the file, within the text budget.
func (l *loader) name(s string, at model.Loc) model.Value { return l.text(s, "", at) }

// oversize reports whether a text of n bytes is longer than a single value
// may be. Such a text is not modelled; the first one gives the diagnostic.
func (l *loader) oversize(n int, at model.Loc) bool {
	if n > parse.MaxStringBytes && l.truncated == nil {
		d := parse.NewDiagnostic(parse.CodeValueTruncated, parse.Location{Unit: l.in.Unit, Path: l.in.Path, Line: at.Line, Column: at.Col}, "a value exceeds the size limit and is not modelled")
		l.truncated = &d
	}
	return n > parse.MaxStringBytes
}

// text converts a text of the file into a string value (redacted when it
// holds a credential), or into Unknown when a limit refuses it.
func (l *loader) text(s, key string, at model.Loc) model.Value {
	if l.oversize(len(s), at) {
		return model.NewUnknown(reasonTruncated, at)
	}
	if !l.charge(len(s), at) {
		return model.NewUnknown(reasonUnparsed, at)
	}
	return model.NewString(s, key, at)
}

// scalar converts a scalar into a string value (redacted when it holds a
// credential); an absent value is null and a list or mapping is Unknown.
func (l *loader) scalar(v *parse.YAMLValue, key string) model.Value {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return model.NewNull(loc(v))
	case !isScalar(v):
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
	if value, ok := l.values[v]; ok {
		return value
	}
	value := l.text(v.Text, key, loc(v))
	l.values[v] = value
	return value
}

// value converts a subtree as written: mappings, lists and scalars.
func (l *loader) value(v *parse.YAMLValue) model.Value {
	switch {
	case v != nil && v.Kind == parse.YAMLMap:
		members := make([]model.Member, 0, len(v.Members))
		for _, m := range v.Members {
			members = append(members, model.Member{Key: m.Name, Value: l.value(m.Value)})
		}
		return model.NewMap(members, loc(v))
	case v != nil && v.Kind == parse.YAMLSeq:
		return l.list(v)
	}
	return l.scalar(v, "")
}

// list converts a scalar or a list into a list; an absent value is empty.
func (l *loader) list(v *parse.YAMLValue) model.Value {
	var items []model.Value
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
	case v.Kind == parse.YAMLSeq:
		for _, e := range v.Elems {
			items = append(items, l.value(e))
		}
	default:
		items = append(items, l.value(v))
	}
	return model.NewList(items, loc(v))
}

// reference is an unresolved CI reference with the reason it is unresolved.
// The parser resolves none: what a reference names is never opened or fetched.
func reference(kind string, target model.Value, pin, reason string, extra ...model.Member) model.Value {
	members := append(model.CIReference(kind, target, pin).Members(), model.Member{Key: "reason", Value: str(reason)})
	return model.NewMap(append(members, extra...), target.Loc())
}

// numericParts is the number of dot-separated decimal parts of s, or 0.
func numericParts(s string) int {
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return 0
		}
	}
	return len(parts)
}

// newOrb classifies one entry of orbs by its version form. Only a full
// version is fixed; a range, volatile, dev:, no version and a URL are not.
func (l *loader) newOrb(alias parse.YAMLMember) orb {
	v := alias.Value
	at := model.Loc{Line: alias.KeyPos.Line, Col: alias.KeyPos.Column}
	target, version := l.scalar(v, ""), model.NewNull(at)
	kind, pin, reason := "unknown", "", "external"
	_, ver, hasVersion := strings.Cut(strings.TrimSpace(textOf(v)), "@")
	switch parts := numericParts(ver); {
	case v != nil && v.Kind == parse.YAMLMap:
		target, kind, reason = l.name(alias.Name, at), "inline", "inline_not_expanded"
	case !isScalar(v):
	case strings.Contains(v.Text, "<<"):
		kind = "template"
	case strings.HasPrefix(v.Text, "http://") || strings.HasPrefix(v.Text, "https://"):
		kind, pin = "url", model.CIPinNone
	case !hasVersion || ver == "":
		kind, pin = "missing", model.CIPinNone
	case ver == "volatile":
		kind, pin = "volatile", model.CIPinNone
	case strings.HasPrefix(ver, "dev:"):
		kind, pin = "dev", model.CIPinNone
	case parts == 3:
		kind, pin = "exact", model.CIPinExactVersion
	case parts == 1 || parts == 2:
		kind, pin = "range", model.CIPinRange
	}
	if hasVersion && kind != "inline" && kind != "url" {
		version = l.name(ver, loc(v))
	}
	ref := reference("orb", target, pin, reason,
		model.Member{Key: "alias", Value: l.name(alias.Name, at)},
		model.Member{Key: "version", Value: version},
		model.Member{Key: "version_kind", Value: str(kind)})
	return orb{ref: ref, pin: pin, reason: reason}
}

func textOf(v *parse.YAMLValue) string {
	if !isScalar(v) {
		return ""
	}
	return v.Text
}

// orbRef is the unresolved reference of a job, command or executor that an
// orb defines: name is "<alias>/<element>". It inherits the pin of the orb.
func (l *loader) orbRef(kind, name string, at model.Loc) model.Value {
	alias, _, _ := strings.Cut(name, "/")
	target := l.name(name, at)
	o, ok := l.orbs[alias]
	if !ok {
		return reference(kind, target, "", "orb_not_declared")
	}
	orbTarget, _ := o.ref.Get("target")
	return reference(kind, target, o.pin, o.reason, model.Member{Key: "orb", Value: orbTarget})
}

// continuation records the configuration file that a parameter of an orb job or command names (continuation,
// path-filtering). It is never opened: a path that leaves the unit is outside_unit; one inside it is a file of its
// own when discovery finds it.
func (l *loader) continuation(params *parse.YAMLValue) []model.Value {
	var out []model.Value
	for _, key := range []string{"configuration_path", "config-path"} {
		v := member(params, key)
		if !isScalar(v) {
			continue
		}
		reason := "not_read"
		switch clean := path.Clean(v.Text); {
		case strings.Contains(v.Text, "<<") || strings.Contains(v.Text, "$"):
			reason = "template"
		case strings.HasPrefix(v.Text, "/") || strings.ContainsAny(v.Text, "\\:\x00") || clean == ".." || strings.HasPrefix(clean, "../"):
			reason = "outside_unit"
		}
		out = append(out, reference("continuation", l.scalar(v, ""), "", reason))
	}
	l.continuations = append(l.continuations, out...)
	return out
}

// build returns the nodes of the file: the pipeline, then each job with its
// steps in workflow order; the jobs that no workflow names come last.
func (l *loader) build(root *parse.YAMLValue) []model.Node {
	if root == nil || root.Kind == parse.YAMLNull {
		root = &parse.YAMLValue{Kind: parse.YAMLMap}
	}
	if root.Kind != parse.YAMLMap {
		l.fail(parse.CodeParseError, root.Pos, "top level is not a mapping")
		return nil
	}
	for _, key := range []string{"orbs", "commands", "executors", "jobs", "workflows"} {
		if v := member(root, key); v != nil && v.Kind != parse.YAMLMap && v.Kind != parse.YAMLNull {
			l.fail(parse.CodeParseError, v.Pos, key+" is not a mapping")
			return nil
		}
	}
	defs := member(root, "jobs")
	l.commands, l.executors, l.defs = index(member(root, "commands")), index(member(root, "executors")), index(defs)
	var orbs, external []model.Value
	if v := member(root, "orbs"); v != nil {
		for _, m := range v.Members {
			o := l.newOrb(m)
			l.orbs[m.Name] = o
			orbs = append(orbs, o.ref)
			if o.reason == "external" {
				external = append(external, o.ref)
			}
		}
	}
	workflows := member(root, "workflows")
	names := l.workflows(workflows)
	if defs != nil {
		for _, d := range defs.Members {
			if !l.usedDefs[d.Name] {
				// Without workflows the job named build runs for every push.
				l.job(use{name: d.Name, at: d.KeyPos, implicit: workflows == nil && d.Name == "build"})
			}
		}
	}
	if l.failed != nil {
		return nil
	}
	at := loc(root)
	setup := member(root, "setup")
	setupValue, complete := model.NewBool(textOf(setup) == "true", loc(setup)), textOf(setup) != "true"
	if setup != nil && setup.Kind != parse.YAMLBool {
		setupValue, complete = model.NewUnknown(reasonUnparsed, loc(setup)), false
	}
	common := model.Node{
		Unit: l.in.Unit, File: l.in.Path, Scope: model.ScopeProject, Client: Client,
		GitTracked: model.NewUnknown(reasonGitIndex, model.Loc{}), // the parser has no git index
	}
	platform := model.Member{Key: "platform", Value: str(Client)}
	nodes := make([]model.Node, 1, 1+l.work)
	for _, j := range l.jobs {
		complete = complete && j.complete
		nodes = l.emit(j, nodes, common, platform)
	}
	// With setup: true the file generates the configuration of the main
	// jobs, so the model of the pipeline is never complete.
	common.Fields = []model.Member{
		{Key: "version", Value: l.scalar(member(root, "version"), "")},
		{Key: "setup", Value: setupValue},
		{Key: "orbs", Value: model.NewList(orbs, at)},
		{Key: "workflows", Value: model.NewList(names, at)},
		{Key: "model_complete", Value: model.NewBool(complete, at)},
	}
	nodes[0] = model.CINode(common, model.KindCIPipeline, at, platform,
		model.Member{Key: "triggers", Value: model.NewList(l.triggers, at)},
		model.Member{Key: "external_references", Value: model.NewList(append(external, l.continuations...), at)})
	if l.failed != nil {
		return nil // a budget ran out while the nodes were built
	}
	return nodes
}

// workflows reads every job entry of every workflow and returns the names
// of the workflows.
func (l *loader) workflows(workflows *parse.YAMLValue) []model.Value {
	var names []model.Value
	if workflows == nil {
		return nil
	}
	for _, w := range workflows.Members {
		if w.Name == "version" && w.Value.Kind != parse.YAMLMap {
			continue // the version key of the legacy form
		}
		jobs := member(w.Value, "jobs")
		if w.Value.Kind != parse.YAMLMap || (jobs != nil && jobs.Kind != parse.YAMLSeq && jobs.Kind != parse.YAMLNull) {
			l.fail(parse.CodeParseError, w.KeyPos, "workflow is not a mapping with a list of jobs")
			return nil
		}
		names = append(names, l.name(w.Name, model.Loc{Line: w.KeyPos.Line, Col: w.KeyPos.Column}))
		if jobs == nil {
			continue
		}
		facts := workflowFacts(w.Value)
		for _, e := range jobs.Elems {
			u := use{workflow: w.Name, name: textOf(e), at: e.Pos, facts: facts}
			if e.Kind == parse.YAMLMap && len(e.Members) == 1 && (e.Members[0].Value.Kind == parse.YAMLMap || e.Members[0].Value.Kind == parse.YAMLNull) {
				u.name, u.params = e.Members[0].Name, e.Members[0].Value
			} else if e.Kind != parse.YAMLString {
				l.fail(parse.CodeParseError, e.Pos, "workflow job is not a name or a mapping of one name")
				return nil
			}
			if l.job(u); l.failed != nil {
				return nil
			}
		}
	}
	return names
}
