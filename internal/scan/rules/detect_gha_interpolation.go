// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// GHAInterpolation follows event expressions into agent-job sinks (§4.10).
type GHAInterpolation struct{}

// Name implements Detector.
func (GHAInterpolation) Name() string { return "gha_untrusted_interpolation" }

// Version implements Detector.
func (GHAInterpolation) Version() int { return 2 }

// Kinds implements Detector.
func (GHAInterpolation) Kinds() []string { return []string{"workflow", "job", "step"} }

// The data lists the detector reads from DetectInput.Lists (scan-engine §4.8).
const (
	interpolationContextsList = "gha_untrusted_contexts"
	interpolationCLIsList     = "gha_agent_clis"
)

var errInterpolationLists = errors.New("rules: gha_untrusted_interpolation needs the data lists " +
	interpolationContextsList + " and " + interpolationCLIsList)

func interpolationLists(l DataLists) (contexts, clis []string, err error) {
	contexts, _ = l.Get(interpolationContextsList)
	clis, _ = l.Get(interpolationCLIsList)
	if len(contexts) == 0 || len(clis) == 0 {
		return nil, nil, errInterpolationLists
	}
	return contexts, clis, nil
}

// CheckParams implements Detector. Both data lists must exist at load.
func (GHAInterpolation) CheckParams(p map[string]any, lists DataLists) error {
	if len(p) > 0 {
		return errors.New("rules: interpolation accepts no params")
	}
	_, _, err := interpolationLists(lists)
	return err
}

// interpolationSink maps a lowercase agent input (inputs are
// case-insensitive) to its sink; "" when the input is not a sink.
func interpolationSink(key string) string {
	switch strings.ToLower(key) {
	case "prompt", "prompt-file":
		return "prompt"
	case "claude_args", "codex-args", "settings":
		return "args"
	}
	return ""
}

// interpolationTarget is one analysed field of a step: src is the producer's
// field name, field the canonical name reported as evidence.
type interpolationTarget struct {
	src, field, sink, pointer string
	value                     model.Value
}

// interpolationUse is one way a field reads env: a shell variable name, or an
// expression over the env context (expr, with name "*" for all of env). Shell
// names are case-sensitive; $env:NAME and env.NAME are not (fold).
type interpolationUse struct {
	name string
	fold bool
	expr string
}

func compareUses(a, b interpolationUse) int {
	if c := cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.expr, b.expr)); c != 0 || a.fold == b.fold {
		return c
	}
	if a.fold {
		return 1
	}
	return -1
}

// interpolationLookup returns the env values a use resolves to; none when the
// workflow does not define the variable (a runner variable such as $HOME).
func interpolationLookup(env []model.Member, u interpolationUse) []model.Value {
	var out []model.Value
	for _, m := range env {
		if m.Key == u.name || u.name == "*" || u.fold && strings.EqualFold(m.Key, u.name) {
			out = append(out, m.Value)
		}
	}
	return out
}

func interpolationField(v model.Value, key string) model.Value { x, _ := v.Get(key); return x }
func interpolationText(v model.Value, key string) string {
	s, _ := interpolationField(v, key).Str()
	return s
}

// interpolationStep is a step node with its position in the index.
type interpolationStep struct {
	model.Node
	at int
}

// interpolationJob names a job of one workflow file.
type interpolationJob struct{ file, id string }

// interpolationDetect is one Detect call.
type interpolationDetect struct {
	contexts, clis []string
	prOnly         bool // of the workflow being read
	out            DetectOutput
}

func (d *interpolationDetect) unknown(file string) {
	d.out.Unassessed = append(d.out.Unassessed, Unassessed{Path: file, Reason: "input_unparsed"})
}

// Detect consumes the producer's lexed expressions and follows one env hop.
func (GHAInterpolation) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	contexts, clis, err := interpolationLists(in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	d := &interpolationDetect{contexts: contexts, clis: clis}
	if in.Nodes == nil {
		d.unknown("")
		return d.out, nil
	}
	steps := map[interpolationJob][]interpolationStep{}
	unplaced := map[string]bool{} // files with a step of an unknown job
	for i, n := range in.Nodes.Nodes() {
		if n.Kind != "step" {
			continue
		}
		id, ok := interpolationField(n.Root(), "job").Str()
		if !ok {
			unplaced[n.File] = true
			continue
		}
		key := interpolationJob{n.File, id}
		steps[key] = append(steps[key], interpolationStep{n, i})
	}
	jobs := map[string][]model.Node{}
	for _, job := range in.Nodes.ByKind("job") {
		jobs[job.File] = append(jobs[job.File], job)
	}
	for _, wf := range in.Nodes.ByKind("workflow") {
		if !d.triggers(wf) {
			continue
		}
		if unplaced[wf.File] {
			d.unknown(wf.File)
		}
		for _, job := range jobs[wf.File] {
			agents := interpolationField(job.Root(), "agent_steps")
			if agents.Kind() != model.KindList {
				d.unknown(job.File)
				continue
			}
			if agents.Len() == 0 {
				continue
			}
			group := steps[interpolationJob{job.File, interpolationText(job.Root(), "id")}]
			for _, step := range group {
				if err := d.step(ctx, wf, job, step, group); err != nil {
					return DetectOutput{}, err
				}
			}
		}
	}
	out := d.out
	slices.SortFunc(out.Hits, CompareHits)
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// triggers reports whether outsiders can start the workflow, and records
// whether only pull requests can.
func (d *interpolationDetect) triggers(wf model.Node) bool {
	classes := interpolationField(wf.Root(), "trigger_classes")
	if classes.Kind() != model.KindList || classes.Len() == 0 {
		d.unknown(wf.File)
		return false
	}
	priv, pr := false, false
	for _, v := range classes.Items() {
		s, ok := v.Str()
		if !ok || s == "unknown" {
			d.unknown(wf.File)
		}
		priv = priv || s == "priv_untrusted"
		pr = pr || s == "pr"
	}
	d.prOnly = pr && !priv
	return priv || pr
}

// env returns the variables a step sees: a later scope overrides the exact
// same name only. The step of a local composite action also sees the env of
// the step that calls the action. A called workflow does not see the env of
// its caller, and its own workflow and job env are not in the model.
func (d *interpolationDetect) env(wf, job model.Node, step interpolationStep, group []interpolationStep) []model.Member {
	root := step.Root()
	var scopes []model.Node
	if interpolationField(root, "reusable").Kind() != model.KindMap {
		scopes = append(scopes, wf, job)
	}
	if interpolationField(root, "composite").Kind() == model.KindMap {
		index, _ := interpolationField(root, "index").Int()
		for _, s := range group {
			at, ok := interpolationField(s.Root(), "index").Int()
			if ok && at == index && interpolationField(s.Root(), "composite").Kind() != model.KindMap {
				scopes = append(scopes, s.Node)
			}
		}
	}
	var members []model.Member
	for _, n := range append(scopes, step.Node) {
		e := interpolationField(n.Root(), "env")
		if e.Kind() != model.KindMap {
			d.unknown(n.File)
		}
		members = append(members, e.Members()...)
	}
	return model.NewMap(members, model.Loc{}).Members()
}

// step reports the untrusted expressions that reach the sinks of one step.
func (d *interpolationDetect) step(ctx context.Context, wf, job model.Node, step interpolationStep, group []interpolationStep) error {
	root := step.Root()
	env := d.env(wf, job, step, group)
	agent, known := interpolationField(root, "is_agent").Bool()
	exprs := interpolationField(root, "expressions")
	if !known || exprs.Kind() != model.KindList {
		d.unknown(step.File)
		return nil
	}
	index, _ := interpolationField(root, "index").Int()
	escape := strings.NewReplacer("~", "~0", "/", "~1").Replace
	base := fmt.Sprintf("/jobs/%s/steps/%d/", escape(interpolationText(root, "job")), index)
	targets := []interpolationTarget{{"run", "run", "run", base + "run", interpolationField(root, "run")}}
	if agent {
		with := interpolationField(root, "with")
		if with.Kind() != model.KindMap {
			d.unknown(step.File)
		}
		for _, m := range with.Members() {
			if sink := interpolationSink(m.Key); sink != "" {
				targets = append(targets, interpolationTarget{"with." + m.Key, "with." + strings.ToLower(m.Key), sink, base + "with/" + escape(m.Key), m.Value})
			}
		}
	}
	called := interpolationField(root, "reusable").Kind() == model.KindMap
	for _, f := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if interpolationInert(f.value) {
			continue
		}
		text, ok := f.value.Str()
		if !ok {
			d.unknown(step.File)
			continue
		}
		var prompts map[interpolationUse]bool
		if f.field == "run" {
			if _, redacted := f.value.Secret(); redacted {
				d.unknown(step.File) // the script's shell variables cannot be read
			}
			if agent {
				prompts = interpolationPrompts(text, d.clis)
			}
		}
		emit := func(expression, ref string, via bool, carrier interpolationUse) {
			sink := f.sink
			if prompts[carrier] {
				sink = "prompt"
			}
			str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
			d.out.Hits = append(d.out.Hits, DetectHit{Subject: step.at, Location: Location{Path: step.File, Line: f.value.Loc().Line, Pointer: f.pointer}, Evidence: map[string]model.Value{
				"expression": str(expression), "context": str(ref), "sink": str(sink), "field": str(f.field),
				"via_env": model.NewBool(via, model.Loc{}), "pr_only": model.NewBool(d.prOnly, model.Loc{}),
			}})
		}
		direct := map[string]bool{}
		var uses []interpolationUse
		for _, e := range exprs.Items() {
			if interpolationText(e, "field") != f.src {
				continue
			}
			expression := interpolationText(e, "text")
			untrusted, _ := interpolationField(e, "untrusted").Bool()
			matched := false
			for _, v := range interpolationField(e, "contexts").Items() {
				ref, _ := v.Str()
				if interpolationUntrusted(ref, d.contexts) {
					emit(expression, ref, false, interpolationUse{expr: expression})
					direct[ref], matched = true, true
				}
				if ref = strings.ToLower(ref); ref == "env" { // toJSON(env)
					uses = append(uses, interpolationUse{name: "*", fold: true, expr: expression})
				} else if name, ok := strings.CutPrefix(ref, "env."); ok {
					uses = append(uses, interpolationUse{name: name, fold: true, expr: expression})
				}
			}
			// The producer saw untrusted text that the detector cannot attribute.
			if untrusted && !matched {
				d.unknown(step.File)
			}
		}
		if f.field == "run" {
			uses = append(uses, interpolationShellUses(text)...)
		}
		slices.SortFunc(uses, compareUses)
		for _, u := range slices.Compact(uses) {
			sources := interpolationLookup(env, u)
			if called && u.expr != "" && len(sources) == 0 {
				d.unknown(step.File) // defined, if at all, by the called workflow
			}
			carrier := u
			if u.expr != "" {
				carrier = interpolationUse{expr: u.expr}
			}
			for _, source := range sources {
				if interpolationInert(source) {
					continue
				}
				s, ok := source.Str()
				if _, redacted := source.Secret(); !ok || redacted {
					d.unknown(step.File)
					continue
				}
				refs, valid := interpolationEnv(s, d.contexts)
				if !valid {
					d.unknown(step.File)
					continue
				}
				for _, r := range refs {
					if !direct[r[1]] {
						emit(r[0], r[1], true, carrier)
					}
				}
			}
		}
	}
	return nil
}

// interpolationInert reports a scalar that cannot hold an expression.
func interpolationInert(v model.Value) bool {
	return v.Kind() == model.KindNull || v.Kind() == model.KindBool || v.Kind() == model.KindInt
}

// interpolationUntrusted matches a reference against gha_untrusted_contexts
// as the producer does: entries are lowercase dotted literals (the list kind
// is literals) in which "*" is any one segment, and a prefix of an entry is
// the whole object.
func interpolationUntrusted(ref string, contexts []string) bool {
	parts := strings.Split(strings.ToLower(ref), ".")
	for _, entry := range contexts {
		pattern := strings.Split(entry, ".")
		if len(parts) > len(pattern) {
			continue
		}
		match := true
		for i, p := range parts {
			match = match && (p == pattern[i] || p == "*" || pattern[i] == "*")
		}
		if match {
			return true
		}
	}
	return false
}

// interpolationPatterns are a template, a token and the start of a name in an
// expression, a shell variable, and the placeholder of an expression in a
// script.
type interpolationPatterns struct {
	template, token, name, shell, mark *regexp.Regexp
}

// interpolationForms compiles the patterns on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var interpolationForms = sync.OnceValues(func() (*interpolationPatterns, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &interpolationPatterns{
		template: regexp.MustCompile(`\$\{\{((?:'[^']*'|[^'}])*)\}\}`),
		token:    regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_-]*|'(?:[^']|'')*'|-?[0-9](?:[eE]\+|[A-Za-z0-9_.-])*|[ \t\r\n]+|[=!<>]=|&&|\|\||[.\[\]()*!,<>])`),
		name:     regexp.MustCompile(`^[A-Za-z_]`),
		shell:    regexp.MustCompile(`\$(?:(\{?(?i:env):)|\{)?([A-Za-z_][A-Za-z0-9_]*)`),
		mark:     regexp.MustCompile(`@SECRUNA_EXPR_([0-9]+)@`),
	}, nil
})

// interpolationRE returns the compiled patterns.
func interpolationRE() *interpolationPatterns {
	p, _ := interpolationForms() // the error is always nil
	return p
}

// interpolationEnv returns the untrusted references of an env definition as
// {expression, context}, read as the workflow parser reads a field (package
// parse imports this one, so its lexer cannot be used here). It is false when
// the text is too long or an expression does not lex.
func interpolationEnv(text string, contexts []string) ([][2]string, bool) {
	if len(text) > 64<<10 || strings.Contains(interpolationRE().template.ReplaceAllLiteralString(text, ""), "${{") {
		return nil, false
	}
	var out [][2]string
	for _, m := range interpolationRE().template.FindAllStringSubmatch(text, -1) {
		var toks []string
		for rest := m[1]; rest != ""; {
			t := interpolationRE().token.FindString(rest)
			if t == "" {
				return nil, false
			}
			rest = rest[len(t):]
			if strings.TrimSpace(t) != "" {
				toks = append(toks, t)
			}
		}
		refs, ok := interpolationRefs(toks)
		if !ok {
			return nil, false
		}
		for _, ref := range refs {
			if interpolationUntrusted(ref, contexts) {
				out = append(out, [2]string{strings.TrimSpace(m[1]), ref})
			}
		}
	}
	return out, true
}

// interpolationRefs returns the context paths of an expression, lowercase and
// with "*" for a numeric, filter or computed index. It is false when a dot is
// not followed by a property.
func interpolationRefs(toks []string) ([]string, bool) {
	at := func(i int) string {
		if i < 0 || i >= len(toks) {
			return ""
		}
		return toks[i]
	}
	var out []string
	for i := 0; i < len(toks); i++ {
		if !interpolationRE().name.MatchString(toks[i]) || at(i-1) == "." || at(i+1) == "(" {
			continue
		}
		ref := strings.ToLower(toks[i])
		for computed := false; !computed; {
			if at(i+1) == "." {
				name := at(i + 2)
				if name != "*" && !interpolationRE().name.MatchString(name) {
					return nil, false
				}
				ref += "." + strings.ToLower(name)
				i += 2
				continue
			}
			if at(i+1) != "[" {
				break
			}
			index, closed := at(i+2), at(i+3) == "]"
			switch {
			case closed && strings.HasPrefix(index, "'"):
				ref += "." + strings.ToLower(strings.ReplaceAll(index[1:len(index)-1], "''", "'"))
				i += 3
			case closed && (index == "*" || strings.ContainsAny(index[:1], "-0123456789")):
				ref += ".*"
				i += 3
			default: // a computed index, whose own references follow
				ref += ".*"
				i++
				computed = true
			}
		}
		out = append(out, ref)
	}
	return out, true
}

// interpolationShellUses returns the variables a script names as $NAME,
// ${NAME…}, $env:NAME and ${env:NAME}. Quoting is not considered: a nested
// shell may expand what this one does not.
func interpolationShellUses(text string) []interpolationUse {
	var out []interpolationUse
	for _, m := range interpolationRE().shell.FindAllStringSubmatch(text, -1) {
		out = append(out, interpolationUse{name: m[2], fold: m[1] != ""})
	}
	return out
}

// interpolationPrompts returns what a script passes as the prompt of an agent
// CLI: expressions (expr) and shell variables. The prompt is the argument of
// the CLI's marker in gha_agent_clis (claude -p TEXT, gemini --prompt=TEXT,
// codex exec TEXT). A prompt elsewhere, such as after another option or on
// standard input, and one in a script that does not parse or exceeds a limit
// of classify.Parse, are not recognised: their sink stays run.
func interpolationPrompts(run string, clis []string) map[interpolationUse]bool {
	var script strings.Builder
	var expressions []string
	end := 0
	plain := func(s string) { script.WriteString(strings.ReplaceAll(s, "@SECRUNA_EXPR_", "@")) }
	for _, m := range interpolationRE().template.FindAllStringSubmatchIndex(run, -1) {
		plain(run[end:m[0]])
		fmt.Fprintf(&script, "@SECRUNA_EXPR_%d@", len(expressions))
		expressions = append(expressions, strings.TrimSpace(run[m[2]:m[3]]))
		end = m[1]
	}
	plain(run[end:])
	parsed, err := classify.Parse(script.String())
	if err != nil {
		return nil
	}
	out := map[interpolationUse]bool{}
	for _, s := range parsed.Segments {
		for _, cli := range clis {
			program, marker, _ := strings.Cut(cli, " ")
			if path.Base(s.Program) != program {
				continue
			}
			for i, a := range s.Args {
				prompt := ""
				if a == marker && i+1 < len(s.Args) {
					prompt = s.Args[i+1]
				} else if strings.HasPrefix(marker, "--") {
					prompt, _ = strings.CutPrefix(a, marker+"=")
					if prompt == a {
						continue
					}
				}
				for _, m := range interpolationRE().mark.FindAllStringSubmatch(prompt, -1) {
					if n, err := strconv.Atoi(m[1]); err == nil && n < len(expressions) {
						out[interpolationUse{expr: expressions[n]}] = true
					}
				}
				for _, u := range interpolationShellUses(prompt) {
					out[u] = true
				}
			}
		}
	}
	return out
}
