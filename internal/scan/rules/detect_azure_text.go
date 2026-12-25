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
)

// azureContributorValues are the predefined variables whose value a pull
// request, commit or branch author writes. Build.SourceBranch and
// Build.SourceBranchName are left out: in a pull-request run they hold the
// merge ref. Build.BuildNumber is added when the run name holds the branch.
// UNVERIFIED Azure reference sections 5, A6.
var azureContributorValues = []string{ //nolint:gochecknoglobals // immutable table
	"System.PullRequest.SourceBranch", "System.PullRequest.SourceRepositoryURI", "Build.SourceVersionMessage",
	"Build.SourceVersionAuthor", "Build.RequestedFor", "Build.RequestedForEmail", "Build.QueuedBy",
}

// azurePatterns are compiled on first use, not at initialisation
// (guard-runtime §2.1 rule 3): a macro $(name), and the variable and
// parameter references of a template expression (variables.X,
// variables['X'], parameters.X).
var azurePatterns = sync.OnceValues(func() (*regexp.Regexp, *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_.]*)\)`),
		regexp.MustCompile(`(variables|parameters)(?:\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)|\[\s*'([^']*)'\s*\])`)
})

// AzureUntrustedText is the detector azure_untrusted_text of SCN-634: in an
// Azure Pipelines job that calls an agent CLI, a contributor-controlled value,
// or a variables: entry whose value references one, that a macro or a
// template expression pastes into a script, or that an environment variable
// carries into the prompt or an argument of the agent, eval, a sh -c or
// bash -c string or an unquoted expansion. Runtime parameters, queue-time
// variables, task.setvariable and API reads are not traced. It walks the
// lines with the walker of bitbucket_untrusted_text; each step has its own
// shell. The platform reference is UNVERIFIED.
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
	// Steps name their job by id; jobs of one id in one file (in other
	// stages) share their steps, which can only add hits.
	var jobs []*azureJob
	pipes := map[string]model.Value{}
	steps := map[string][]int{}
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != azurePlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIPipeline:
			pipes[n.File] = root
		case model.KindCIJob:
			jobs = append(jobs, &azureJob{root: root, file: n.File})
		case model.KindCIStep:
			k := n.File + "\x00" + stringAt(root, "job")
			steps[k] = append(steps[k], i)
		}
	}
	for _, j := range jobs {
		j.steps = steps[j.file+"\x00"+stringAt(j.root, "id")]
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		j.pipe = pipes[j.file]
		j.text(nodes, clis, &out)
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Detail, b.Path+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// text walks the steps of one job.
func (j *azureJob) text(nodes []model.Node, clis []agentCLI, out *DetectOutput) {
	r := j.resolver()
	s := &textStep{job: j.root, files: map[string]string{}}
	unknownEnv := "" // the reason of the first step env that cannot be read
	for _, i := range j.steps {
		n := nodes[i]
		root := n.Root()
		script := ghaField(root, "script")
		raw, ok := script.Str()
		if !ok {
			if script.Kind() != model.KindNull {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: unjudged(script), Detail: detailAzureScript})
			}
			continue
		}
		env := ghaField(root, "env")
		stepEnv := map[string]string{}
		switch {
		case env.Kind() == model.KindMap:
			for _, m := range env.Members() {
				v, known := m.Value.Str()
				if !known && m.Value.Kind() != model.KindNull {
					unknownEnv = cmp.Or(unknownEnv, unjudged(m.Value))
				}
				stepEnv[m.Key] = r.inText(v, 0)
			}
		case env.Kind() != model.KindNull:
			unknownEnv = cmp.Or(unknownEnv, unjudged(env))
		}
		m := r.markers(raw)
		s.vars, s.fixed, s.compound = map[string]string{}, map[string]bool{}, false
		s.p = textPlatform{
			literal: m.literal,
			blank:   m.blank,
			named: func(name string) string {
				if src, ok := stepEnv[name]; ok {
					return azureSource(syntaxEnv, src)
				}
				return azureSource(syntaxEnv, r.envVar(name))
			},
			unquoted: true,
			hit: func(_ *textStep, n model.Node, i int, sink, src, seg string) DetectHit {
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
	if s.unparsed != "" {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: s.unparsed, Detail: detailAzureScript})
	}
	if s.agent {
		out.Hits = append(out.Hits, s.hits...)
		if r.unknown != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: r.unknown, Detail: detailAzureVars})
		}
		if unknownEnv != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: unknownEnv, Detail: detailAzureEnv})
		}
	}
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
	return DetectHit{Subject: i, Location: lineLocation(n), Evidence: map[string]model.Value{
		"file": ghaString(n.File), "job": ghaString(stringAt(j.root, "id")), "value": ghaString(value),
		"syntax": ghaString(syntax), "sink": ghaString(sink), "line": ghaString(seg),
	}}
}

// azureResolver finds the contributor value behind a variable, macro or
// template expression of one job.
type azureResolver struct {
	vars        map[string]string // lower-case name -> value
	webhooks    []string
	branchBuild bool   // the run name holds the source branch name
	unknown     string // the reason of the first variable value the model does not hold
}

func (j *azureJob) resolver() *azureResolver {
	r := &azureResolver{vars: map[string]string{}}
	env := ghaField(ghaField(j.root, "reachable_variables"), "env")
	if env.Kind() != model.KindMap {
		r.unknown = unjudged(env)
	}
	for _, m := range env.Members() {
		v, ok := m.Value.Str()
		if !ok && m.Value.Kind() != model.KindNull {
			r.unknown = cmp.Or(r.unknown, unjudged(m.Value))
		}
		r.vars[strings.ToLower(m.Key)] = v
	}
	r.branchBuild = strings.Contains(strings.ToLower(stringAt(j.pipe, "name")), "build.sourcebranchname")
	for _, t := range ghaField(j.pipe, "triggers").Items() {
		for _, h := range ghaField(t, "webhooks").Items() {
			if s, ok := h.Str(); ok {
				r.webhooks = append(r.webhooks, s)
			}
		}
	}
	return r
}

// variable is the contributor value a variable name holds: a predefined
// one, or a variables: entry whose value references one.
func (r *azureResolver) variable(name string, depth int) string {
	if i := slices.IndexFunc(azureContributorValues, func(v string) bool { return strings.EqualFold(v, name) }); i >= 0 {
		return azureContributorValues[i]
	}
	if r.branchBuild && strings.EqualFold(name, "Build.BuildNumber") {
		return "Build.BuildNumber"
	}
	if v, ok := r.vars[strings.ToLower(name)]; ok && depth < 8 {
		return r.inText(v, depth+1)
	}
	return ""
}

// inText is the first contributor value that a macro or template expression
// of text references.
func (r *azureResolver) inText(text string, depth int) string {
	macro, _ := azurePatterns()
	for _, m := range macro.FindAllStringSubmatch(text, -1) {
		if v := r.variable(m[1], depth); v != "" {
			return v
		}
	}
	for _, expr := range azureExpressions(text) {
		if v := r.expression(expr, depth); v != "" {
			return v
		}
	}
	return ""
}

// expression is the contributor value of one template expression: a
// webhook parameter or a variable that holds one. Runtime parameters are
// set by whoever queues the run and are not sources.
func (r *azureResolver) expression(expr string, depth int) string {
	_, template := azurePatterns()
	for _, m := range template.FindAllStringSubmatch(expr, -1) {
		name := cmp.Or(m[2], m[3])
		if m[1] == "parameters" {
			first, _, _ := strings.Cut(name, ".")
			if slices.Contains(r.webhooks, first) {
				return "parameters." + first
			}
			continue
		}
		if v := r.variable(name, depth); v != "" {
			return v
		}
	}
	return ""
}

// envVar is the contributor value of an environment variable that Azure
// sets from a variable: the name upper-cased with dots as underscores.
func (r *azureResolver) envVar(name string) string {
	norm := func(s string) string { return strings.ToUpper(strings.ReplaceAll(s, ".", "_")) }
	if name != norm(name) {
		return ""
	}
	for _, v := range azureContributorValues {
		if norm(v) == name {
			return v
		}
	}
	if r.branchBuild && name == "BUILD_BUILDNUMBER" {
		return "Build.BuildNumber"
	}
	for _, k := range slices.Sorted(maps.Keys(r.vars)) {
		if norm(k) == name {
			return r.variable(k, 0)
		}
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
	srcs         []string // the source of each marker; "" for none
	restore      func(string) string
}

// markers replaces each macro that pastes a contributor value, and every
// template expression, with a marker the shell walker reads as one word;
// restore puts the original text back for evidence.
func (r *azureResolver) markers(text string) azureMarked {
	out := azureMarked{prefix: "SECRUNA_AZ_VALUE_"}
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
		b.WriteString(mark(raw, azureSource(syntaxTemplate, r.expression(raw[3:len(raw)-2], 0))))
		rest = rest[start+end+2:]
	}
	macro, _ := azurePatterns()
	out.text = macro.ReplaceAllStringFunc(b.String(), func(raw string) string {
		if v := r.variable(raw[2:len(raw)-1], 0); v != "" {
			return mark(raw, azureSource(syntaxMacro, v))
		}
		return raw
	})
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
