// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	scanrules "github.com/secruna/secruna/internal/scan/rules"
)

// GHATokenKind is the kind of one token of a workflow expression.
type GHATokenKind uint8

// The token kinds of scan-engine §4.10 definition 6.
const (
	GHATokString GHATokenKind = iota + 1 // a '…' literal, quotes removed and '' decoded
	GHATokNumber                         // a number literal
	GHATokIdent                          // a context, property, function or keyword name
	GHATokOp                             // ( ) [ ] . , ! < <= > >= == != && || *
)

// String returns the kind's name.
func (k GHATokenKind) String() string {
	switch k {
	case GHATokString:
		return "string"
	case GHATokNumber:
		return "number"
	case GHATokIdent:
		return "ident"
	case GHATokOp:
		return "op"
	}
	return "unknown"
}

// GHAToken is one token of a workflow expression.
type GHAToken struct {
	Kind GHATokenKind
	Text string
}

// The sinks of an analysed field (scan-engine §4.10, detector SCN-604).
const (
	SinkRun    = "run"
	SinkPrompt = "prompt"
	SinkArgs   = "args"
	SinkWith   = "with"
	SinkEnv    = "env"
	SinkIf     = "if"
)

// Limits of the expression analysis; beyond them an expression is unparsed
// (and so untrusted).
const (
	// MaxGHAExprTokens is the number of tokens of one expression.
	MaxGHAExprTokens = 10_000
	// MaxGHAExprsPerField is the number of ${{ }} expressions of one field.
	MaxGHAExprsPerField = 1_000
)

// GHALimitNotFollowed is the "Limits of this scan" text of definition 9.
const GHALimitNotFollowed = "Untrusted text is not followed through step and job outputs, artefacts, caches, " +
	"files written by one step and read by another, or text an agent fetches through its tools."

// ghaPatterns are built on first use, not at initialisation (guard-runtime
// §2.1 rule 3), and only once, because every reference of an expression is
// matched against the first: the data list gha_untrusted_contexts (definition
// 6) split into segments, lowercase paths in which "*" is any one property or
// index; and process.env with the property read from it, when that is a
// literal name, in one of the groups.
var ghaPatterns = sync.OnceValues(func() ([][]string, *regexp.Regexp) { //nolint:gochecknoglobals // immutable, built once
	return splitPaths(scanrules.BuiltinListValues("gha_untrusted_contexts")...),
		regexp.MustCompile(`\bprocess\s*(?:\?\.|\.)\s*env\b(?:\s*(?:\?\.|\.)\s*([A-Za-z_]\w*)|` +
			`\s*(?:\?\.)?\s*\[\s*(?:'(\w+)'|"(\w+)")\s*\])?`)
})

func splitPaths(paths ...string) [][]string {
	out := make([][]string, len(paths))
	for i, p := range paths {
		out[i] = strings.Split(p, ".")
	}
	return out
}

var (
	errGHALex   = errors.New("expression does not lex")
	errGHALimit = errors.New("expression exceeds the token limit")
)

// LexGHAExpression lexes one bare expression (the text between ${{ and }},
// or an if condition). It does not check the order of the tokens. The error
// never quotes the input.
func LexGHAExpression(s string) ([]GHAToken, error) {
	toks, _, err := lexGHA(s, 0, false)
	return toks, err
}

// lexGHA lexes s from i. With stop it ends after a "}}" outside a string and
// returns the index after it; on an error it returns the index after the next
// "}}" (or the end) so that the caller can go on.
func lexGHA(s string, i int, stop bool) ([]GHAToken, int, error) {
	var toks []GHAToken
	fail := func(at int, err error) ([]GHAToken, int, error) {
		if !stop {
			return toks, len(s), err
		}
		if k := strings.Index(s[at:], "}}"); k >= 0 {
			return toks, at + k + 2, err
		}
		return toks, len(s), err
	}
	for i < len(s) {
		if len(toks) >= MaxGHAExprTokens {
			return fail(i, errGHALimit)
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case stop && c == '}' && i+1 < len(s) && s[i+1] == '}':
			return toks, i + 2, nil
		case c == '\'':
			var b strings.Builder
			j := i + 1
			for ; ; j++ {
				if j >= len(s) {
					return toks, len(s), errGHALex
				}
				if s[j] == '\'' {
					if j+1 < len(s) && s[j+1] == '\'' {
						b.WriteByte('\'')
						j++
						continue
					}
					break
				}
				b.WriteByte(s[j])
			}
			toks, i = append(toks, GHAToken{GHATokString, b.String()}), j+1
		case startsGHANumber(s[i:]):
			j := i + 1
			for j < len(s) && (isIdentByte(s[j]) || s[j] == '.' ||
				((s[j] == '+' || s[j] == '-') && (s[j-1] == 'e' || s[j-1] == 'E'))) {
				j++
			}
			if !isGHANumber(s[i:j]) {
				return fail(j, errGHALex)
			}
			toks, i = append(toks, GHAToken{GHATokNumber, s[i:j]}), j
		case isIdentByte(c) && c != '-':
			j := i + 1
			for j < len(s) && isIdentByte(s[j]) {
				j++
			}
			toks, i = append(toks, GHAToken{GHATokIdent, s[i:j]}), j
		default:
			op := ""
			if i+1 < len(s) && slices.Contains([]string{"==", "!=", "<=", ">=", "&&", "||"}, s[i:i+2]) {
				op = s[i : i+2]
			} else if strings.IndexByte("()[].,!<>*", c) >= 0 {
				op = s[i : i+1]
			}
			if op == "" {
				return fail(i, errGHALex)
			}
			toks, i = append(toks, GHAToken{GHATokOp, op}), i+len(op)
		}
	}
	if stop {
		return toks, len(s), errGHALex
	}
	return toks, len(s), nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// startsGHANumber reports whether s starts with a digit after an optional
// sign and an optional point.
func startsGHANumber(s string) bool {
	if s != "" && (s[0] == '-' || s[0] == '+') {
		s = s[1:]
	}
	s = strings.TrimPrefix(s, ".")
	return s != "" && isDigit(s[0])
}

// isGHANumber reports whether s is a decimal, 0x or 0o number literal.
func isGHANumber(s string) bool {
	if digits, ok := strings.CutPrefix(s, "0x"); ok {
		return digits != "" && strings.Trim(digits, "0123456789abcdefABCDEF") == ""
	}
	if digits, ok := strings.CutPrefix(s, "0o"); ok {
		return digits != "" && strings.Trim(digits, "01234567") == ""
	}
	if strings.Trim(s, "0123456789.eE+-") != "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil || errors.Is(err, strconv.ErrRange)
}

func isIdentByte(c byte) bool {
	return isDigit(c) || c == '_' || c == '-' || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

// GHAContextRef is one context reference of an expression, its path
// lowercase with indexes as properties and "*" for a numeric, filter or
// computed index.
type GHAContextRef struct {
	Path string
	// Name is the secret name as written for secrets.<name> and
	// secrets['<name>'], and "" for every other reference. It names the
	// reference only; no secret is resolved.
	Name string
	// Untrusted is true when the path matches gha_untrusted_contexts or is a
	// whole object that holds such a path.
	Untrusted bool
	// WholeObject is true when the path is an object above an untrusted path
	// (toJSON(github.event)).
	WholeObject bool
	// NotFollowed is true for step and job outputs (definition 9).
	NotFollowed bool
}

// GHAExpression is one ${{ }} expression of a field.
type GHAExpression struct {
	Text      string
	Contexts  []GHAContextRef // in source order
	Functions []string        // function names in source order
	// Untrusted is true when a context is untrusted or the expression is
	// unparsed or malformed (fail closed).
	Untrusted bool
	// Unparsed is true when the expression does not lex or exceeds a limit; its
	// Contexts and Functions are then not known.
	Unparsed bool
	// Malformed is true when the expression lexes but GitHub refuses the order
	// of its tokens; Contexts and Functions are those it names.
	Malformed bool
}

// GHAExpressions returns every ${{ }} expression of a field value in order.
// With bare (an if condition), the text outside the ${{ }} expressions, when
// it is not blank, is one more expression placed first.
func GHAExpressions(text string, bare bool) []GHAExpression {
	out, outer := ghaTemplates(text)
	if bare {
		if o := strings.TrimSpace(outer); o != "" {
			toks, _, err := lexGHA(outer, 0, false)
			out = append([]GHAExpression{newGHAExpression(o, toks, err)}, out...)
		}
	}
	return out
}

// ghaTemplates returns the ${{ }} expressions of text and text with each of
// them blanked out.
func ghaTemplates(text string) ([]GHAExpression, string) {
	var out []GHAExpression
	outer := []byte(text)
	blank := func(from, to int) {
		for j := from; j < to; j++ {
			outer[j] = ' '
		}
	}
	for i := 0; i < len(text); {
		k := strings.Index(text[i:], "${{")
		if k < 0 {
			break
		}
		start := i + k + 3
		if len(out) >= MaxGHAExprsPerField {
			blank(start-3, len(text))
			return append(out, newGHAExpression(text[start:], nil, errGHALimit)), string(outer)
		}
		toks, end, err := lexGHA(text, start, true)
		inner := text[start:end]
		if err == nil {
			inner = inner[:len(inner)-2]
		}
		out = append(out, newGHAExpression(strings.TrimSpace(inner), toks, err))
		blank(start-3, end)
		i = end
	}
	return out, string(outer)
}

func newGHAExpression(text string, toks []GHAToken, err error) GHAExpression {
	e := GHAExpression{Text: text}
	if err != nil {
		e.Unparsed, e.Untrusted = true, true
		return e
	}
	e.Contexts, e.Functions = ghaReferences(toks)
	e.Malformed = !wellFormedGHA(toks)
	e.Untrusted = e.Malformed
	for _, c := range e.Contexts {
		e.Untrusted = e.Untrusted || c.Untrusted
	}
	return e
}

func isOp(toks []GHAToken, i int, op string) bool {
	return i >= 0 && i < len(toks) && toks[i].Kind == GHATokOp && toks[i].Text == op
}

// isGHALiteral reports whether an identifier is a literal and no context.
func isGHALiteral(name string) bool {
	return slices.Contains([]string{"true", "false", "null", "nan", "infinity"}, strings.ToLower(name))
}

// wellFormedGHA reports whether every operator has its operands and every
// parenthesis and index is balanced. An empty expression has no operand and
// is malformed. It keeps the open groups in a list and
// does not recurse, so nesting needs no limit of its own.
func wellFormedGHA(toks []GHAToken) bool {
	const (
		group = '('
		call  = 'f'
		index = '['
	)
	var open []byte
	inside := func(kind byte) bool { return len(open) > 0 && open[len(open)-1] == kind }
	operand := false // the tokens before i end in a complete operand
	deref := false   // that operand can be followed by a property or an index
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if !operand {
			switch {
			case t.Kind == GHATokString || t.Kind == GHATokNumber:
				operand, deref = true, false
			case t.Kind == GHATokIdent && isOp(toks, i+1, "("):
				i++
				if isOp(toks, i+1, ")") {
					i++
					operand, deref = true, true
				} else {
					open = append(open, call)
				}
			case t.Kind == GHATokIdent:
				operand, deref = true, !isGHALiteral(t.Text)
			case t.Text == "(":
				open = append(open, group)
			case t.Text == "*" && isOp(toks, i-1, "[") && isOp(toks, i+1, "]"):
				operand = true
			case t.Text != "!":
				return false
			}
			continue
		}
		if t.Kind != GHATokOp {
			return false
		}
		switch t.Text {
		case "==", "!=", "<", "<=", ">", ">=", "&&", "||":
			operand = false
		case ",":
			if !inside(call) {
				return false
			}
			operand = false
		case ")":
			if !inside(group) && !inside(call) {
				return false
			}
			open, deref = open[:len(open)-1], true
		case "]":
			if !inside(index) {
				return false
			}
			open, deref = open[:len(open)-1], true
		case "[":
			if !deref {
				return false
			}
			open, operand = append(open, index), false
		case ".":
			if !deref || i+1 >= len(toks) || toks[i+1].Kind != GHATokIdent && !isOp(toks, i+1, "*") {
				return false
			}
			i++
		default: // ( ! *
			return false
		}
	}
	return len(open) == 0 && operand
}

// ghaReferences finds the context references and function calls of a token
// list. A string literal is never a reference.
func ghaReferences(toks []GHAToken) ([]GHAContextRef, []string) {
	var refs []GHAContextRef
	var funcs []string
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.Kind != GHATokIdent || isOp(toks, i-1, "."):
			continue
		case isOp(toks, i+1, "("):
			funcs = append(funcs, t.Text)
			continue
		case isGHALiteral(t.Text):
			continue
		}
		segs := []string{strings.ToLower(t.Text)}
		name := "" // the secret name as written (Path stays lowercase)
		j := i + 1
	path:
		for j < len(toks) {
			switch {
			case isOp(toks, j, ".") && j+1 < len(toks) && toks[j+1].Kind == GHATokIdent:
				if j == i+1 && segs[0] == "secrets" {
					name = toks[j+1].Text
				}
				segs, j = append(segs, strings.ToLower(toks[j+1].Text)), j+2
			case isOp(toks, j, ".") && isOp(toks, j+1, "*"):
				segs, j = append(segs, "*"), j+2
			case isOp(toks, j, "[") && isOp(toks, j+2, "]") && toks[j+1].Kind == GHATokString:
				if j == i+1 && segs[0] == "secrets" {
					name = toks[j+1].Text
				}
				segs, j = append(segs, strings.ToLower(toks[j+1].Text)), j+3
			case isOp(toks, j, "[") && isOp(toks, j+2, "]") && (toks[j+1].Kind == GHATokNumber || isOp(toks, j+1, "*")):
				segs, j = append(segs, "*"), j+3
			case isOp(toks, j, "["):
				// a computed index may be any property; its own references
				// are read by the outer loop
				segs, j = append(segs, "*"), j+1
				break path
			default:
				break path
			}
		}
		ref := classifyGHAPath(segs)
		if len(segs) == 2 { // secrets.x.y names no secret
			ref.Name = name
		}
		refs = append(refs, ref)
		i = j - 1
	}
	return refs, funcs
}

// classifyGHAPath matches one reference against gha_untrusted_contexts. A
// "*" on either side matches any property. Matrix and every path not in the
// list are trusted (definition 8).
func classifyGHAPath(segs []string) GHAContextRef {
	r := GHAContextRef{Path: strings.Join(segs, ".")}
	untrusted, _ := ghaPatterns()
	for _, p := range untrusted {
		if len(segs) > len(p) || !ghaPathMatch(segs, p[:len(segs)]) {
			continue
		}
		r.Untrusted = true
		r.WholeObject = r.WholeObject || len(segs) < len(p)
	}
	if len(segs) > 2 && slices.Contains([]string{"steps", "needs", "jobs"}, segs[0]) && segs[2] == "outputs" {
		r.NotFollowed = true
	}
	return r
}

func ghaPathMatch(a, p []string) bool {
	for i := range a {
		if a[i] != p[i] && a[i] != "*" && p[i] != "*" {
			return false
		}
	}
	return true
}

// GHAField is one analysed field of a job or a step.
type GHAField struct {
	Field       string // if, run, with.NAME, env.NAME
	Sink        string
	Pos         YAMLPos
	Expressions []GHAExpression
	// Tainted is true when untrusted text reaches the field directly or
	// through one env variable; ViaEnv when only through env.
	Tainted bool
	ViaEnv  bool
	// TaintEnv names the tainted env variables the field uses, sorted; "*" is
	// any variable of an env whose names are not known.
	TaintEnv []string
	// NotFollowed is true when the field uses a step or job output.
	NotFollowed bool
}

// GHAStepExprs is the analysis of one step; Index is its position in steps.
type GHAStepExprs struct {
	Index  int
	Fields []GHAField
}

// GHAJobExprs is the analysis of one job: its own if, with and env, and its
// steps that are mappings, in order.
type GHAJobExprs struct {
	Fields []GHAField
	Steps  []GHAStepExprs
	// WorkflowEnv is the analysis of the workflow-level env.* fields.
	WorkflowEnv []GHAField
}

// ghaEnvVar is one env variable in scope.
type ghaEnvVar struct {
	name    string
	tainted bool
}

// ghaScope is the env scope of one job; keys of vars are lowercase.
type ghaScope struct {
	vars map[string]ghaEnvVar
	// unknown is true when an env is not a mapping and is not provably
	// trusted (env: ${{ fromJSON(github.event.issue.body) }}): every variable
	// use is then tainted (fail closed).
	unknown bool
}

// AnalyzeGHAJob lexes every expression in the if, run, with.* and env.*
// fields of one job and its steps (scan-engine §4.10 definition 6) and
// follows one hop of env: a variable of the workflow, job or step env defined
// from an untrusted expression taints $NAME, ${NAME}, $env:NAME, env.NAME and
// the process.env.NAME of a github-script step throughout the same job,
// irrespective of step order or fixed-value overrides. A variable defined
// only from another env variable is not tainted (one hop). An env given as an
// untrusted expression (not a mapping) taints every variable use of the job,
// and a variable whose value is a mapping or list is tainted. WorkflowEnv
// records the workflow's own env fields.
func AnalyzeGHAJob(workflow, job *YAMLValue) GHAJobExprs {
	scope := &ghaScope{vars: make(map[string]ghaEnvVar)}
	wfEnv := yamlMember(workflow, "env")
	scope.add(wfEnv)
	scope.add(yamlMember(job, "env"))
	steps := yamlMember(job, "steps")
	if steps != nil && steps.Kind == YAMLSeq {
		for _, st := range steps.Elems {
			if st.Kind == YAMLMap {
				scope.add(yamlMember(st, "env"))
			}
		}
	}
	out := GHAJobExprs{Fields: ghaFields(job, scope)}
	if wfEnv != nil {
		out.WorkflowEnv = ghaFields(&YAMLValue{Kind: YAMLMap, Members: []YAMLMember{{Name: "env", Value: wfEnv}}}, scope)
	}
	if steps != nil && steps.Kind == YAMLSeq {
		for i, st := range steps.Elems {
			if st.Kind != YAMLMap {
				continue
			}
			out.Steps = append(out.Steps, GHAStepExprs{Index: i, Fields: ghaFields(st, scope)})
		}
	}
	return out
}

// add adds env definitions to the job's shared scope. Once tainted, a name
// retains its first tainted definition as evidence. An env that is not a
// mapping makes the scope unknown unless it is only trusted expressions.
func (s *ghaScope) add(env *YAMLValue) {
	switch {
	case env == nil || env.Kind == YAMLNull:
		return
	case env.Kind != YAMLMap:
		exprs := GHAExpressions(env.Text, false)
		s.unknown = s.unknown || env.Kind == YAMLSeq || len(exprs) == 0 || anyUntrusted(exprs)
		return
	}
	for _, m := range env.Members {
		key := strings.ToLower(m.Name)
		if s.vars[key].tainted {
			continue
		}
		v := ghaEnvVar{name: m.Name}
		if m.Value != nil {
			// what a variable holds whose value is no scalar is not known
			v.tainted = m.Value.Kind == YAMLMap || m.Value.Kind == YAMLSeq || anyUntrusted(GHAExpressions(m.Value.Text, false))
		}
		s.vars[key] = v
	}
}

func anyUntrusted(exprs []GHAExpression) bool {
	return slices.ContainsFunc(exprs, func(e GHAExpression) bool { return e.Untrusted })
}

// ghaFields analyses the if, run, with.* and env.* fields of a job or step.
func ghaFields(node *YAMLValue, scope *ghaScope) []GHAField {
	var out []GHAField
	if v := yamlMember(node, "if"); v != nil {
		out = append(out, ghaField("if", SinkIf, v, scope, true))
	}
	if v := yamlMember(node, "run"); v != nil {
		out = append(out, ghaField("run", SinkRun, v, scope, false))
	}
	script := isGitHubScript(yamlMember(node, "uses"))
	for _, key := range []string{"with", "env"} {
		m := yamlMember(node, key)
		if m == nil || m.Kind == YAMLNull {
			continue
		}
		if m.Kind != YAMLMap {
			// given as one expression or as a list; key is also its sink
			out = append(out, ghaField(key, key, m, scope, false))
			continue
		}
		for _, mb := range m.Members {
			if mb.Value == nil {
				continue
			}
			sink := SinkEnv
			if key == "with" {
				sink = ghaWithSink(mb.Name)
			}
			f := ghaField(key+"."+mb.Name, sink, mb.Value, scope, false)
			if script && key == "with" && strings.EqualFold(mb.Name, "script") {
				f.addEnv(scope.scriptEnvUses(mb.Value.Text))
			}
			out = append(out, f)
		}
	}
	return out
}

// isGitHubScript reports whether uses names actions/github-script, whose
// script input is JavaScript that reads env variables from process.env.
func isGitHubScript(uses *YAMLValue) bool {
	if uses == nil {
		return false
	}
	action, _, _ := strings.Cut(uses.Text, "@")
	return strings.EqualFold(action, "actions/github-script")
}

// ghaWithSink is the sink of one with input; input ids are
// case-insensitive (the runner reads INPUT_<NAME in upper case>).
func ghaWithSink(name string) string {
	switch strings.ToLower(name) {
	case "prompt", "prompt-file":
		return SinkPrompt
	case "claude_args", "codex-args", "settings":
		return SinkArgs
	}
	return SinkWith
}

func ghaField(name, sink string, v *YAMLValue, scope *ghaScope, bare bool) GHAField {
	f := GHAField{Field: name, Sink: sink, Pos: v.Pos, Expressions: nestedExpressions(v, bare)}
	f.Tainted = anyUntrusted(f.Expressions)
	var envs []string
	for _, e := range f.Expressions {
		for _, c := range e.Contexts {
			f.NotFollowed = f.NotFollowed || c.NotFollowed
			if n, ok := strings.CutPrefix(c.Path, "env."); ok && !strings.Contains(n, ".") {
				envs = append(envs, scope.use(n)...)
			}
		}
	}
	if sink == SinkRun {
		for _, n := range shellVarUses(v.Text) {
			envs = append(envs, scope.use(n)...)
		}
	}
	f.addEnv(envs)
	return f
}

// addEnv records that the field uses the tainted variables names.
func (f *GHAField) addEnv(names []string) {
	if len(names) == 0 {
		return
	}
	f.ViaEnv = f.ViaEnv || !f.Tainted
	f.Tainted = true
	f.TaintEnv = append(f.TaintEnv, names...)
	slices.Sort(f.TaintEnv)
	f.TaintEnv = slices.Compact(f.TaintEnv)
}

// nestedExpressions returns the expressions of v and, when v is a mapping or
// list, of every value in it, in source order.
func nestedExpressions(v *YAMLValue, bare bool) []GHAExpression {
	if v == nil {
		return nil
	}
	out := GHAExpressions(v.Text, bare)
	for _, m := range v.Members {
		out = append(out, nestedExpressions(m.Value, false)...)
	}
	for _, e := range v.Elems {
		out = append(out, nestedExpressions(e, false)...)
	}
	return out
}

// use returns the tainted variable that a use of name reads, or nothing.
func (s *ghaScope) use(name string) []string {
	if ev := s.vars[strings.ToLower(name)]; ev.tainted {
		return []string{ev.name}
	}
	if s.unknown {
		return []string{name}
	}
	return nil
}

// scriptEnvUses returns the tainted variables that a github-script script
// reads. A process.env without a literal name (process.env[k], const {A} =
// process.env) may read every variable.
func (s *ghaScope) scriptEnvUses(script string) []string {
	_, processEnv := ghaPatterns()
	var out []string
	whole := false
	for _, m := range processEnv.FindAllStringSubmatch(script, -1) {
		if name := m[1] + m[2] + m[3]; name != "" {
			out = append(out, s.use(name)...)
		} else {
			whole = true
		}
	}
	if !whole {
		return out
	}
	for _, v := range s.vars {
		if v.tainted {
			out = append(out, v.name)
		}
	}
	if s.unknown {
		out = append(out, "*")
	}
	return out
}

// shellVarUses returns the names of $NAME, ${NAME…} and $env:NAME in a run
// script, in order. Quoting is not considered: a use in single quotes or in a
// quoted heredoc counts, because an inner shell (bash -c '… $NAME') can still
// expand it.
func shellVarUses(s string) []string {
	var out []string
	name := func(i int) int {
		j := i
		for j < len(s) && (s[j] == '_' || isDigit(s[j]) || (s[j]|0x20 >= 'a' && s[j]|0x20 <= 'z')) {
			j++
		}
		if j > i && isDigit(s[i]) {
			return i
		}
		return j
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		start := i + 1
		switch {
		case strings.HasPrefix(s[start:], "{"):
			start++
		case len(s) >= start+4 && strings.EqualFold(s[start:start+4], "env:"):
			start += 4
		}
		if end := name(start); end > start {
			out = append(out, s[start:end])
			i = end - 1
		}
	}
	return out
}
