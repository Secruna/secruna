// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
)

// The syntaxes through which a value reaches a script (evidence syntax).
const (
	syntaxMacro    = "macro"
	syntaxTemplate = "template"
	syntaxEnv      = "env"
	// sinkScript is a macro or template expression pasted into the text
	// of a script step, which the shell reads as code.
	sinkScript = "script"
)

// The details of the detector's unassessed records (fixed text, SEC-4).
const (
	detailAzureScript = "a script of the job cannot be read"
	detailAzureVars   = "a variable value of the agent job cannot be read"
	detailAzureEnv    = "a step env of the agent job cannot be read"
	detailAzureParam  = "a template parameter used by the agent job cannot be judged"
	detailAzureHooks  = "the webhook resources of the pipeline cannot be read"
)

// maxAzureAliases bounds the chain of variables: entries that is followed.
const maxAzureAliases = 1000

// azureContributorValues are the predefined variables whose value a pull
// request, commit or branch author writes. Build.SourceBranch and
// Build.SourceBranchName are left out: in a pull-request run they hold the
// merge ref. Build.BuildNumber is added when the run name holds the branch.
// UNVERIFIED Azure reference sections 5, A6.
var azureContributorValues = []string{ //nolint:gochecknoglobals // immutable table
	"System.PullRequest.SourceBranch", "System.PullRequest.SourceRepositoryURI", "Build.SourceVersionMessage",
	"Build.SourceVersionAuthor", "Build.RequestedFor", "Build.RequestedForEmail", "Build.QueuedBy",
}

// azureForms are the reference forms of the detector: a macro $(name); the
// variable and parameter references of a template expression (variables.X,
// variables['X'], parameters.X); a shell expansion, with ${NAME:-x} and the
// other operators that keep the value but not ${NAME:+x}, which replaces it;
// and the environment of PowerShell, $env:NAME and ${env:NAME}.
type azureForms struct{ macro, template, varRef, psEnv *regexp.Regexp }

// azureFormsOnce compiles the forms on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var azureFormsOnce = sync.OnceValues(func() (*azureForms, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &azureForms{
		macro:    regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_.]*)\)`),
		template: regexp.MustCompile(`(variables|parameters)(?:\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)|\[\s*'([^']*)'\s*\])`),
		varRef:   regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:\}|:[^+]|[^A-Za-z0-9_:+}])|([A-Za-z_][A-Za-z0-9_]*))`),
		psEnv:    regexp.MustCompile(`(?i)\$(?:\{env:([^{}]+)\}|env:([a-z0-9_]+))`),
	}, nil
})

// azurePatterns returns the compiled reference forms.
func azurePatterns() *azureForms {
	f, _ := azureFormsOnce() // the error is always nil
	return f
}

// AzureUntrustedText is the detector azure_untrusted_text of SCN-634: in an
// Azure Pipelines job that calls an agent CLI, a contributor-controlled value,
// or a variables: entry whose value references one, that a macro or a
// template expression pastes into a script, or that an environment variable
// carries into the prompt or an argument of the agent, eval, a sh -c or
// bash -c string or an unquoted expansion. Runtime parameters, queue-time
// variables, task.setvariable and API reads are not traced. It walks the
// lines with the walker of bitbucket_untrusted_text; each step has its own
// shell. A hit is located in the file that holds the step. The platform
// reference is UNVERIFIED.
type AzureUntrustedText struct{ BitbucketUntrustedText }

// Name is the detector name used in rule files.
func (AzureUntrustedText) Name() string { return "azure_untrusted_text" }

// Kinds includes the pipeline for its name and webhook resources.
func (AzureUntrustedText) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// Detect walks each Azure job in model order. A job that calls no agent
// yields no hit; a script, variable or env the model does not hold leaves
// the job not assessed.
func (AzureUntrustedText) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	if in.Nodes == nil {
		return out, nil
	}
	nodes := in.Nodes.Nodes()
	// Jobs of one id may stand in several stages: the index pairs the steps.
	var jobs []*azureJob
	pipes := map[string]model.Value{}
	steps := map[string][]int{}
	var keys []string
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != azurePlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIPipeline:
			pipes[n.File] = root
		case model.KindCIJob:
			jobs, keys = append(jobs, &azureJob{root: root, file: n.File}), append(keys, azureJobKey(n))
		case model.KindCIStep:
			steps[azureJobKey(n)] = append(steps[azureJobKey(n)], i)
		}
	}
	for k, j := range jobs {
		j.steps = steps[keys[k]]
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		j.pipe = pipes[j.file]
		j.text(nodes, clis, &out)
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Detail+"\x00"+a.Reason, b.Path+"\x00"+b.Detail+"\x00"+b.Reason)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// text walks the steps of one job.
func (j *azureJob) text(nodes []model.Node, clis []agentCLI, out *DetectOutput) {
	r := j.resolver()
	s := &textStep{job: j.root, files: map[string]string{}}
	for _, i := range j.steps {
		raw, ok, reason := azureScript(nodes[i].Root())
		if reason != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: reason, Detail: detailAzureScript})
		}
		if ok {
			j.script(s, r, nodes[i], i, raw, clis)
		}
	}
	if s.unparsed != "" {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: s.unparsed, Detail: detailAzureScript})
	}
	if s.agent {
		out.Hits = append(out.Hits, s.hits...)
		for _, detail := range slices.Sorted(maps.Keys(r.unknown)) {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: r.unknown[detail], Detail: detail})
		}
	}
}

// script walks the script raw of the step node n (position i).
func (j *azureJob) script(s *textStep, r *azureResolver, n model.Node, i int, raw string, clis []agentCLI) {
	// PowerShell reads the environment as $env:NAME, whatever the case of the
	// name, and does not split a value into words; $NAME is its own variable.
	ps := azurePowerShell(n)
	env := r.stepEnv(n, ps)
	var m azureMarked
	if ps {
		m = r.markers(raw, azureStepLocation(n).Path, env)
	} else {
		m = r.markers(raw, azureStepLocation(n).Path, nil)
	}
	s.vars, s.fixed, s.compound = map[string]string{}, map[string]bool{}, false
	s.p = textPlatform{
		literal: m.literal,
		blank:   m.blank,
		named: func(name string) string {
			if ps {
				return azureSource(syntaxEnv, m.env[name])
			}
			return azureSource(syntaxEnv, env(name))
		},
		varRef:   azurePatterns().varRef,
		unquoted: !ps,
		hit: func(s *textStep, n model.Node, i int, sink, src, seg string) DetectHit {
			if u := azureSplit(s, sink, src, seg); u != "" {
				sink, src = sinkUnquoted, u
			}
			return j.hit(n, i, sink, src, m.restore(seg))
		},
	}
	start := len(s.hits)
	s.walkText(n, i, m.text, clis, 0)
	// A macro or template expression is code wherever it stands in the
	// script: one script hit for each value that no other sink reported.
	reported := map[string]bool{}
	for _, h := range s.hits[start:] {
		syntax, _ := h.Evidence["syntax"].Str()
		value, _ := h.Evidence["value"].Str()
		reported[azureSource(syntax, value)] = true
	}
	for _, line := range strings.Split(m.text, "\n") {
		for _, src := range m.sources(line) {
			if !reported[src] {
				reported[src] = true
				s.hits = append(s.hits, j.hit(n, i, sinkScript, src, m.restore(strings.TrimSpace(line))))
			}
		}
	}
}

// azurePowerShell reports whether PowerShell runs the script of a step.
func azurePowerShell(n model.Node) bool {
	switch ghaText(azureStepKind(n)) {
	case "pwsh", "powershell":
		return true
	case "task":
		return slices.Contains([]string{"PowerShell", "AzurePowerShell"}, stringAt(n.Root(), "task"))
	}
	return false
}

// azureSplit is the source of an environment variable that the agent call seg
// expands unquoted, "" when none: the shell splits it into further arguments
// of the agent, which is more than text of the prompt or of one argument.
func azureSplit(s *textStep, sink, src, seg string) string {
	if !s.p.unquoted || (sink != sinkPrompt && sink != sinkArgs) || !strings.HasPrefix(src, syntaxEnv+"\x00") {
		return ""
	}
	q := *s
	q.p.literal = nil // a macro is reported by its own syntax
	out := q.unquoted(seg, 0)
	s.unparsed = q.unparsed
	return out
}

// azureSource encodes the syntax and value of a source; "" for none.
func azureSource(syntax, value string) string {
	if value == "" {
		return ""
	}
	return syntax + "\x00" + value
}

func (j *azureJob) hit(n model.Node, i int, sink, src, seg string) DetectHit {
	syntax, value, _ := strings.Cut(src, "\x00")
	if sink == sinkUnquoted && syntax != syntaxEnv {
		sink = sinkScript
	}
	loc := azureStepLocation(n)
	return DetectHit{Subject: i, Location: loc, Evidence: map[string]model.Value{
		"file": ghaString(loc.Path), "job": ghaString(stringAt(j.root, "id")), "value": ghaString(value),
		"syntax": ghaString(syntax), "sink": ghaString(sink), "line": ghaString(seg),
	}}
}

// azureVar is the value of a variables: entry and the file that holds it.
type azureVar struct {
	value model.Value
	file  string
}

// azureResolver finds the contributor value behind a variable, macro or
// template expression of one job.
type azureResolver struct {
	file        string              // the pipeline file
	vars        map[string]azureVar // lower-case name -> value
	envs        map[string]string   // environment name -> key of vars
	webhooks    []string
	noHooks     string // the reason why webhooks is not known
	branchBuild bool   // the run name holds the source branch name
	// unknown is the reason for each detail of a value that the job may use
	// and the model does not hold.
	unknown map[string]string

	// found holds the variables that are settled. The others that were visited
	// are in open, in the order of pending, with the lowest position of
	// pending that they lead to; low is that position for the current one.
	found   map[string]string
	open    map[string]int
	pending []string
	low     int
}

func (j *azureJob) resolver() *azureResolver {
	r := &azureResolver{
		file: j.file, vars: map[string]azureVar{}, envs: map[string]string{}, unknown: map[string]string{},
		found: map[string]string{}, open: map[string]int{},
	}
	reachable := ghaField(j.root, "reachable_variables")
	env := ghaField(reachable, "env")
	if env.Kind() != model.KindMap {
		r.note(detailAzureVars, unjudged(env))
	}
	files := map[string]string{}
	for _, m := range ghaField(reachable, "env_files").Members() {
		files[m.Key] = ghaText(m.Value)
	}
	for _, m := range env.Members() {
		if _, ok := m.Value.Str(); !ok && m.Value.Kind() != model.KindNull {
			r.note(detailAzureVars, unjudged(m.Value))
		}
		r.vars[strings.ToLower(m.Key)] = azureVar{value: m.Value, file: cmp.Or(files[m.Key], j.file)}
	}
	for _, k := range slices.Sorted(maps.Keys(r.vars)) {
		if name := azureEnvName(k); r.envs[name] == "" {
			r.envs[name] = k
		}
	}
	r.branchBuild = strings.Contains(strings.ToLower(stringAt(j.pipe, "name")), "build.sourcebranchname")
	hooks := ghaField(j.pipe, "webhooks")
	if hooks.IsUnknown() {
		r.noHooks = unjudged(hooks)
	}
	for _, h := range hooks.Items() {
		if s, ok := h.Str(); ok {
			r.webhooks = append(r.webhooks, s)
		}
	}
	return r
}

// note keeps the first reason of a detail.
func (r *azureResolver) note(detail, reason string) {
	r.unknown[detail] = cmp.Or(r.unknown[detail], reason)
}

// text is a value as text; one that the model redacted is noted as detail.
func (r *azureResolver) text(v model.Value, detail string) string {
	if _, redacted := v.Secret(); redacted {
		r.note(detail, reasonUnsupported)
		return ""
	}
	return ghaText(v)
}

// stepEnv returns the lookup of the contributor value that an environment
// variable of the step n holds; fold: names are given in upper case.
func (r *azureResolver) stepEnv(n model.Node, fold bool) func(string) string {
	env, file := fieldValue(n, "env"), azureStepLocation(n).Path
	if env.Kind() != model.KindMap && env.Kind() != model.KindNull {
		r.note(detailAzureEnv, unjudged(env))
	}
	values, known := map[string]model.Value{}, map[string]string{}
	for _, m := range env.Members() {
		if _, ok := m.Value.Str(); !ok && m.Value.Kind() != model.KindNull {
			r.note(detailAzureEnv, unjudged(m.Value))
		}
		if fold {
			m.Key = strings.ToUpper(m.Key)
		}
		values[m.Key] = m.Value
	}
	return func(name string) string {
		src, ok := known[name]
		if !ok {
			if v, set := values[name]; set {
				src = r.inText(r.text(v, detailAzureEnv), file)
			} else {
				src = r.envVar(name)
			}
			known[name] = src
		}
		return src
	}
}

// variable is the contributor value a variable name holds: a predefined
// one, or a variables: entry whose value references one.
func (r *azureResolver) variable(name string) string {
	if i := slices.IndexFunc(azureContributorValues, func(v string) bool { return strings.EqualFold(v, name) }); i >= 0 {
		return azureContributorValues[i]
	}
	if r.branchBuild && strings.EqualFold(name, "Build.BuildNumber") {
		return "Build.BuildNumber"
	}
	name = strings.ToLower(name)
	v, ok := r.vars[name]
	if !ok {
		return ""
	}
	if src, ok := r.found[name]; ok {
		return src
	}
	if pos, ok := r.open[name]; ok {
		r.low = min(r.low, pos)
		return ""
	}
	if len(r.pending) >= maxAzureAliases {
		r.note(detailAzureVars, reasonUnsupported)
		return ""
	}
	pos, outer := len(r.pending), r.low
	r.open[name], r.low, r.pending = pos, pos, append(r.pending, name)
	text := r.text(v.value, detailAzureVars)
	src := r.inText(text, v.file)
	if expr, ok := strings.CutPrefix(strings.TrimSpace(text), "$["); ok && src == "" {
		src = r.expression(expr, v.file) // a runtime expression $[ ]
	}
	if src == "" && r.low < pos {
		// A cycle through a variable that is still open: not settled.
		r.open[name], r.low = r.low, min(outer, r.low)
		return ""
	}
	// What is pending from here on leads to a variable that is open, and so to
	// src when there is one; without one the cycle is closed and holds none.
	for _, k := range r.pending[pos:] {
		r.found[k] = src
		delete(r.open, k)
	}
	r.pending, r.low = r.pending[:pos], outer
	return src
}

// inText is the first contributor value that a macro or template expression
// of text, read from file, references.
func (r *azureResolver) inText(text, file string) string {
	for _, m := range azurePatterns().macro.FindAllStringSubmatch(text, -1) {
		if v := r.variable(m[1]); v != "" {
			return v
		}
	}
	for _, expr := range azureExpressions(text) {
		if v := r.expression(expr, file); v != "" {
			return v
		}
	}
	return ""
}

// expression is the contributor value of one template expression: a
// webhook parameter or a variable that holds one. Runtime parameters are
// set by whoever queues the run and are not sources; the parameters of a
// template file are set where it is used, which the model does not hold.
func (r *azureResolver) expression(expr, file string) string {
	for _, m := range azurePatterns().template.FindAllStringSubmatch(expr, -1) {
		name := cmp.Or(m[2], m[3])
		if m[1] == "parameters" {
			first, _, _ := strings.Cut(name, ".")
			switch {
			case slices.Contains(r.webhooks, first):
				return "parameters." + first
			case file != r.file:
				r.note(detailAzureParam, reasonUnsupported)
			case r.noHooks != "":
				r.note(detailAzureHooks, r.noHooks)
			}
			continue
		}
		if v := r.variable(name); v != "" {
			return v
		}
	}
	return ""
}

// azureEnvName is the environment variable that Azure sets from a variable:
// the name upper-cased with dots as underscores.
func azureEnvName(name string) string { return strings.ToUpper(strings.ReplaceAll(name, ".", "_")) }

// envVar is the contributor value of an environment variable that Azure
// sets from a variable.
func (r *azureResolver) envVar(name string) string {
	for _, v := range azureContributorValues {
		if azureEnvName(v) == name {
			return v
		}
	}
	if r.branchBuild && name == "BUILD_BUILDNUMBER" {
		return "Build.BuildNumber"
	}
	if k, ok := r.envs[name]; ok {
		return r.variable(k)
	}
	return ""
}

// azureExpressions returns the inner text of the ${{ }} expressions of text.
func azureExpressions(text string) []string {
	var out []string
	for {
		start := strings.Index(text, "${{")
		if start < 0 {
			return out
		}
		end := strings.Index(text[start:], "}}")
		if end < 0 {
			return out
		}
		out = append(out, text[start+3:start+end])
		text = text[start+end+2:]
	}
}

// azureMarked is a script whose macros and template expressions are markers:
// the prefix, the position in srcs and a closing underscore.
type azureMarked struct {
	text, prefix string
	srcs         []string          // the source of each marker; "" for none
	env          map[string]string // the marker of a PowerShell environment reference -> its value
	restore      func(string) string
}

// markers replaces each macro that pastes a contributor value, and every
// template expression, with a marker the shell walker reads as one word;
// restore puts the original text back for evidence. With env, the lookup of
// a PowerShell step, a reference $env:NAME to a contributor value becomes the
// shell variable ${marker}. file is the file that holds text.
func (r *azureResolver) markers(text, file string, env func(string) string) azureMarked {
	out := azureMarked{prefix: "SECRUNA_AZ_VALUE_", env: map[string]string{}}
	for strings.Contains(text, out.prefix) {
		out.prefix += "_"
	}
	var pairs []string
	mark := func(raw, src string) string {
		m := fmt.Sprintf("%s%d_", out.prefix, len(out.srcs))
		pairs = append(pairs, m, raw)
		out.srcs = append(out.srcs, src)
		return m
	}
	var b strings.Builder
	for rest := text; ; {
		start := strings.Index(rest, "${{")
		end := -1
		if start >= 0 {
			end = strings.Index(rest[start:], "}}")
		}
		if end < 0 {
			b.WriteString(rest)
			break
		}
		raw := rest[start : start+end+2]
		b.WriteString(rest[:start])
		b.WriteString(mark(raw, azureSource(syntaxTemplate, r.expression(raw[3:len(raw)-2], file))))
		rest = rest[start+end+2:]
	}
	out.text = azurePatterns().macro.ReplaceAllStringFunc(b.String(), func(raw string) string {
		if v := r.variable(raw[2 : len(raw)-1]); v != "" {
			return mark(raw, azureSource(syntaxMacro, v))
		}
		return raw
	})
	if env != nil {
		out.text = azurePatterns().psEnv.ReplaceAllStringFunc(out.text, func(raw string) string {
			_, name, _ := strings.Cut(strings.TrimSuffix(raw, "}"), ":")
			v := env(strings.ToUpper(name))
			if v == "" {
				return raw
			}
			m := fmt.Sprintf("%s%d_", out.prefix, len(out.srcs))
			pairs = append(pairs, "${"+m+"}", raw)
			out.srcs, out.env[m] = append(out.srcs, ""), v
			return "${" + m + "}"
		})
	}
	out.restore = strings.NewReplacer(pairs...).Replace
	return out
}

// each calls fn with the bounds and source of each marker of text, in text
// order, until fn returns false.
func (m azureMarked) each(text string, fn func(start, end int, src string) bool) {
	for pos := 0; ; {
		start := strings.Index(text[pos:], m.prefix)
		if start < 0 {
			return
		}
		start += pos
		pos = start + len(m.prefix)
		digits, _, closed := strings.Cut(text[pos:], "_")
		k, err := strconv.Atoi(digits)
		if !closed || err != nil || k < 0 || k >= len(m.srcs) {
			continue
		}
		pos += len(digits) + 1
		if !fn(start, pos, m.srcs[k]) {
			return
		}
	}
}

// sources lists the contributor sources that the markers of text paste.
func (m azureMarked) sources(text string) []string {
	var out []string
	m.each(text, func(_, _ int, src string) bool {
		if src != "" {
			out = append(out, src)
		}
		return true
	})
	return out
}

// literal is the first of sources, or "".
func (m azureMarked) literal(text string) string {
	first := ""
	m.each(text, func(_, _ int, src string) bool {
		first = src
		return src == ""
	})
	return first
}

// blank is blankSingle that keeps the markers: Azure pastes the value before
// the shell reads the quotes.
func (m azureMarked) blank(text string) string {
	b := []byte(blankSingle(text))
	m.each(text, func(start, end int, _ string) bool {
		copy(b[start:end], text[start:end])
		return true
	})
	return string(b)
}
