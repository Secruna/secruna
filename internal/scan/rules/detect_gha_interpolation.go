// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// GHAInterpolation follows event expressions into agent-job sinks (§4.10).
type GHAInterpolation struct{}

// Name implements Detector.
func (GHAInterpolation) Name() string { return "gha_untrusted_interpolation" }

// Version implements Detector.
func (GHAInterpolation) Version() int { return 1 }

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

// interpolationUse is one env variable a field reads: a shell variable is
// case-sensitive, an env.NAME expression is not.
type interpolationUse struct {
	name string
	fold bool
}

func compareUses(a, b interpolationUse) int {
	if c := strings.Compare(a.name, b.name); c != 0 {
		return c
	}
	switch {
	case a.fold == b.fold:
		return 0
	case a.fold:
		return 1
	}
	return -1
}

// interpolationLookup returns the env values a use resolves to; none when the
// workflow does not define the variable (a runner variable such as $HOME).
func interpolationLookup(env []model.Member, u interpolationUse) []model.Value {
	var out []model.Value
	for _, m := range env {
		if m.Key == u.name || u.fold && strings.EqualFold(m.Key, u.name) {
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

// Detect consumes the producer's lexed expressions and follows one env hop.
func (GHAInterpolation) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	contexts, clis, err := interpolationLists(in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	escape := strings.NewReplacer("~", "~0", "/", "~1").Replace
	var out DetectOutput
	unknown := func(path string) {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: path, Reason: "input_unparsed"})
	}
	if in.Nodes == nil {
		unknown("")
		return out, nil
	}
	for _, wf := range in.Nodes.ByKind("workflow") {
		classes := interpolationField(wf.Root(), "trigger_classes")
		if classes.Kind() != model.KindList || classes.Len() == 0 {
			unknown(wf.File)
			continue
		}
		priv, pr := false, false
		for _, v := range classes.Items() {
			s, ok := v.Str()
			if !ok || s == "unknown" {
				unknown(wf.File)
			}
			priv = priv || s == "priv_untrusted"
			pr = pr || s == "pr"
		}
		if !priv && !pr {
			continue
		}
		for _, job := range in.Nodes.ByKind("job") {
			if job.File != wf.File {
				continue
			}
			agents := interpolationField(job.Root(), "agent_steps")
			if agents.Kind() != model.KindList {
				unknown(job.File)
				continue
			}
			if agents.Len() == 0 {
				continue
			}
			for i, step := range in.Nodes.Nodes() {
				if err := ctx.Err(); err != nil {
					return DetectOutput{}, err
				}
				if step.Kind != "step" || step.File != wf.File || interpolationText(step.Root(), "job") != interpolationText(job.Root(), "id") {
					continue
				}
				// Effective env: a later scope overrides the exact same name only.
				var env []model.Member
				for _, n := range []model.Node{wf, job, step} {
					e := interpolationField(n.Root(), "env")
					if e.Kind() != model.KindMap {
						unknown(n.File)
					}
					for _, m := range e.Members() {
						env = append(slices.DeleteFunc(env, func(x model.Member) bool { return x.Key == m.Key }), m)
					}
				}
				agent, known := interpolationField(step.Root(), "is_agent").Bool()
				exprs := interpolationField(step.Root(), "expressions")
				if !known || exprs.Kind() != model.KindList {
					unknown(step.File)
					continue
				}
				index, _ := interpolationField(step.Root(), "index").Int()
				base := fmt.Sprintf("/jobs/%s/steps/%d/", escape(interpolationText(step.Root(), "job")), index)
				targets := []interpolationTarget{{"run", "run", "run", base + "run", interpolationField(step.Root(), "run")}}
				if with := interpolationField(step.Root(), "with"); agent && with.IsUnknown() {
					unknown(step.File)
				} else if agent {
					for _, m := range with.Members() {
						if sink := interpolationSink(m.Key); sink != "" {
							targets = append(targets, interpolationTarget{"with." + m.Key, "with." + strings.ToLower(m.Key), sink, base + "with/" + escape(m.Key), m.Value})
						}
					}
				}
				for _, f := range targets {
					value := f.value
					if value.Kind() == model.KindNull {
						continue
					}
					if value.IsUnknown() {
						unknown(step.File)
						continue
					}
					text, ok := value.Str()
					if !ok {
						unknown(step.File)
						continue
					}
					emit := func(expression, ref string, via bool, carrier string) {
						hitSink := f.sink
						if f.field == "run" && agent && interpolationPrompt(text, expression, carrier, clis) {
							hitSink = "prompt"
						}
						str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
						out.Hits = append(out.Hits, DetectHit{Subject: i, Location: Location{Path: step.File, Line: value.Loc().Line, Pointer: f.pointer}, Evidence: map[string]model.Value{
							"expression": str(expression), "context": str(ref), "sink": str(hitSink), "field": str(f.field),
							"via_env": model.NewBool(via, model.Loc{}), "pr_only": model.NewBool(!priv && pr, model.Loc{}),
						}})
					}
					direct := map[string]bool{}
					var uses []interpolationUse
					for _, e := range exprs.Items() {
						if interpolationText(e, "field") != f.src {
							continue
						}
						untrusted, _ := interpolationField(e, "untrusted").Bool()
						matched := false
						for _, v := range interpolationField(e, "contexts").Items() {
							ref, _ := v.Str()
							if interpolationUntrusted(ref, contexts) {
								emit(interpolationText(e, "text"), ref, false, "")
								direct[ref], matched = true, true
							}
							if name, ok := strings.CutPrefix(strings.ToLower(ref), "env."); ok {
								uses = append(uses, interpolationUse{name, true})
							}
						}
						// The producer saw untrusted text that the detector cannot attribute.
						if untrusted && !matched {
							unknown(step.File)
						}
					}
					if f.field == "run" {
						for _, m := range regexp.MustCompile(`\$(?:\{|env:)?([A-Za-z_][A-Za-z0-9_]*)`).FindAllStringSubmatch(text, -1) {
							uses = append(uses, interpolationUse{m[1], false})
						}
					}
					slices.SortFunc(uses, compareUses)
					for _, u := range slices.Compact(uses) {
						for _, source := range interpolationLookup(env, u) {
							s, ok := source.Str()
							_, probe := source.Secret()
							if source.IsUnknown() || !ok || probe {
								unknown(step.File)
								continue
							}
							refs, valid := interpolationEnv(s, contexts)
							if !valid {
								unknown(step.File)
								continue
							}
							for _, r := range refs {
								if !direct[r[1]] {
									emit(r[0], r[1], true, u.name)
								}
							}
						}
					}
				}
			}
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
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

// interpolationEnv lexes references in env definitions, skipping string literals.
// Only literal property dereferences are followed; computed ones are not assessed.
func interpolationEnv(text string, contexts []string) ([][2]string, bool) {
	var out [][2]string
	if len(text) > 64<<10 {
		return nil, false
	}
	token := regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*|'(?:[^']|'')*'|[0-9]+|\s+|==|!=|&&|\|\||[.\[\]()*!,<>+/-])`)
	for strings.Contains(text, "${{") {
		_, rest, _ := strings.Cut(text, "${{")
		start := rest
		var toks []string
		for !strings.HasPrefix(rest, "}}") {
			t := token.FindString(rest)
			if t == "" {
				return nil, false
			}
			rest = rest[len(t):]
			if strings.TrimSpace(t) != "" {
				toks = append(toks, t)
			}
		}
		text = rest[2:]
		expression := strings.TrimSpace(start[:len(start)-len(rest)])
		for i := 0; i < len(toks); i++ {
			if !strings.EqualFold(toks[i], "github") {
				continue
			}
			ref := "github"
			for i+1 < len(toks) {
				if toks[i+1] == "." {
					if i+2 >= len(toks) || !regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*|\*)$`).MatchString(toks[i+2]) {
						return nil, false
					}
					ref += "." + strings.ToLower(toks[i+2])
					i += 2
					continue
				}
				if toks[i+1] == "[" {
					if i+3 >= len(toks) || toks[i+3] != "]" || !strings.HasPrefix(toks[i+2], "'") {
						return nil, false
					}
					ref += "." + strings.ToLower(strings.Trim(toks[i+2], "'"))
					i += 3
					continue
				}
				break
			}
			if interpolationUntrusted(ref, contexts) {
				out = append(out, [2]string{expression, ref})
			}
		}
	}
	return out, true
}

// interpolationPrompt distinguishes the agent CLI's -p argument from other
// run text. A shell carrier matches case-sensitively, env.NAME does not.
func interpolationPrompt(run, expression, carrier string, clis []string) bool {
	marker := "SECRUNA_INTERPOLATION"
	if carrier != "" {
		variable := regexp.MustCompile(`\$(?:\{` + regexp.QuoteMeta(carrier) + `\}|(?:env:)?` + regexp.QuoteMeta(carrier) + `\b)`)
		run = variable.ReplaceAllString(run, marker)
	}
	run = regexp.MustCompile(`\$\{\{[^}]*\}\}`).ReplaceAllStringFunc(run, func(s string) string {
		inner := strings.TrimSpace(s[3 : len(s)-2])
		if inner == expression || carrier != "" && strings.EqualFold(inner, "env."+carrier) {
			return marker
		}
		return "GHA_EXPR"
	})
	parsed, err := classify.Parse(run)
	if err != nil {
		return false
	}
	for _, s := range parsed.Segments {
		for _, cli := range clis {
			program, _, _ := strings.Cut(cli, " ")
			if s.Program != program {
				continue
			}
			for i, a := range s.Args {
				if a == "-p" && i+1 < len(s.Args) && strings.Contains(s.Args[i+1], marker) {
					return true
				}
			}
		}
	}
	return false
}
