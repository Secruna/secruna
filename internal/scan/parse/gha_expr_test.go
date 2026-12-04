// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestLexGHAExpression: strings, numbers, identifiers, property dereference,
// function calls and operators become tokens; a doubled quote inside a string is one quote.
func TestLexGHAExpression(t *testing.T) {
	got, err := LexGHAExpression(`format('{0} it''s', github.event['issue'].title) == 'x' && !(a.b.*.c >= -1.5) || x[0] != null`)
	if err != nil {
		t.Fatalf("lex: %v", err)
	}
	var shown []string
	for _, tk := range got {
		shown = append(shown, tk.Kind.String()+":"+tk.Text)
	}
	want := []string{
		"ident:format", "op:(", "string:{0} it's", "op:,", "ident:github", "op:.", "ident:event", "op:[",
		"string:issue", "op:]", "op:.", "ident:title", "op:)", "op:==", "string:x", "op:&&", "op:!", "op:(",
		"ident:a", "op:.", "ident:b", "op:.", "op:*", "op:.", "ident:c", "op:>=", "number:-1.5", "op:)",
		"op:||", "ident:x", "op:[", "number:0", "op:]", "op:!=", "ident:null",
	}
	if !reflect.DeepEqual(want, shown) {
		t.Errorf("tokens:\n got %q\nwant %q", shown, want)
	}
	for _, bad := range []string{`'open`, `a + b`, `a } b`, `a ; b`} {
		if _, err := LexGHAExpression(bad); err == nil {
			t.Errorf("LexGHAExpression(%q): no error, want one", bad)
		}
	}
}

// exprSummary shows the context references of one ${{ }} text as
// "path[!]" (! = untrusted) and the function names.
func exprSummary(t *testing.T, text string) (refs []string, funcs []string, untrusted bool) {
	t.Helper()
	es := GHAExpressions(text, false)
	if len(es) != 1 {
		t.Fatalf("GHAExpressions(%q): %d expressions, want 1", text, len(es))
	}
	for _, c := range es[0].Contexts {
		s := c.Path
		if c.Untrusted {
			s += "!"
		}
		refs = append(refs, s)
	}
	return refs, es[0].Functions, es[0].Untrusted
}

// TestGHAContextMatching is acceptance criteria 1 and 3: untrusted contexts,
// whole objects, matrix and literals.
func TestGHAContextMatching(t *testing.T) {
	tests := []struct {
		text      string
		refs      []string
		funcs     []string
		untrusted bool
	}{
		{`${{ github.event.pull_request.title }}`, []string{"github.event.pull_request.title!"}, nil, true},
		{`${{ format('{0}', github.head_ref) }}`, []string{"github.head_ref!"}, []string{"format"}, true},
		{`${{ toJSON(github.event) }}`, []string{"github.event!"}, []string{"toJSON"}, true},
		{`${{ github.sha }}`, []string{"github.sha"}, nil, false},
		{`${{ matrix.os }}`, []string{"matrix.os"}, nil, false},
		// criterion 3: a literal is not a context reference
		{`${{ 'github.event.issue.title' }}`, nil, nil, false},
		{`${{ contains('github.event.issue.title', 'x') }}`, nil, []string{"contains"}, false},
		// case, index and filter forms are normalised
		{`${{ GitHub.Event.Issue.Title }}`, []string{"github.event.issue.title!"}, nil, true},
		{`${{ github.event['issue']['body'] }}`, []string{"github.event.issue.body!"}, nil, true},
		{`${{ github.event.commits[0].message }}`, []string{"github.event.commits.*.message!"}, nil, true},
		{`${{ join(github.event.commits.*.author.name) }}`, []string{"github.event.commits.*.author.name!"}, []string{"join"}, true},
		{`${{ github.event.workflow_run.head_branch }}`, []string{"github.event.workflow_run.head_branch!"}, nil, true},
		{`${{ github.event.pull_request.number }}`, []string{"github.event.pull_request.number"}, nil, false},
		// a computed index is any property: fail closed
		{`${{ github.event[inputs.k] }}`, []string{"github.event.*!", "inputs.k"}, nil, true},
		// whole objects that hold untrusted text
		{`${{ toJSON(github) }}`, []string{"github!"}, []string{"toJSON"}, true},
		{`${{ github.event.issue }}`, []string{"github.event.issue!"}, nil, true},
		{`${{ github.event.issue.title == 'x' && matrix.os }}`, []string{"github.event.issue.title!", "matrix.os"}, nil, true},
		{`${{ steps.s.outputs.title }}`, []string{"steps.s.outputs.title"}, nil, false},
		{`${{ true && null }}`, nil, nil, false},
	}
	for _, tt := range tests {
		refs, funcs, untrusted := exprSummary(t, tt.text)
		if !reflect.DeepEqual(tt.refs, refs) {
			t.Errorf("%s: references %q, want %q", tt.text, refs, tt.refs)
		}
		if !reflect.DeepEqual(tt.funcs, funcs) {
			t.Errorf("%s: functions %q, want %q", tt.text, funcs, tt.funcs)
		}
		if untrusted != tt.untrusted {
			t.Errorf("%s: untrusted %v, want %v", tt.text, untrusted, tt.untrusted)
		}
	}
}

// TestGHASecretName: context paths stay lowercase for
// every consumer, secrets included, and only Name keeps a secret name as
// written. A computed or whole secrets reference names no secret.
func TestGHASecretName(t *testing.T) {
	tests := []struct {
		text  string
		paths []string
		names []string
	}{
		{`${{ secrets.GitHub_Token }}`, []string{"secrets.github_token"}, []string{"GitHub_Token"}},
		{`${{ Secrets.X }}`, []string{"secrets.x"}, []string{"X"}},
		{`${{ secrets['My_Key'] }}`, []string{"secrets.my_key"}, []string{"My_Key"}},
		{`${{ github.Ref }}`, []string{"github.ref"}, []string{""}},
		{`${{ toJSON(secrets) }}`, []string{"secrets"}, []string{""}},
		{`${{ secrets[inputs.k] }}`, []string{"secrets.*", "inputs.k"}, []string{"", ""}},
		{`${{ secrets.*.x }}`, []string{"secrets.*.x"}, []string{""}},
	}
	for _, tt := range tests {
		es := GHAExpressions(tt.text, false)
		if len(es) != 1 {
			t.Fatalf("%s: %d expressions, want 1", tt.text, len(es))
		}
		var paths, names []string
		for _, c := range es[0].Contexts {
			paths, names = append(paths, c.Path), append(names, c.Name)
		}
		if diff := cmp.Diff(tt.paths, paths); diff != "" {
			t.Errorf("%s: paths (-want +got): %s", tt.text, diff)
		}
		if diff := cmp.Diff(tt.names, names); diff != "" {
			t.Errorf("%s: names (-want +got): %s", tt.text, diff)
		}
	}
}

// TestGHAExpressionsExtraction: every ${{ }} of a value is found, a "}}"
// inside a string does not end it, a bare if is one expression, and an
// expression that does not lex is unparsed and untrusted (fail closed).
func TestGHAExpressionsExtraction(t *testing.T) {
	es := GHAExpressions("echo ${{ github.sha }} ${{ format('}}', github.head_ref) }} done", false)
	if len(es) != 2 || es[0].Text != "github.sha" || es[1].Text != "format('}}', github.head_ref)" || !es[1].Untrusted {
		t.Errorf("two expressions: got %+v", es)
	}
	if es := GHAExpressions("plain text $HOME", false); len(es) != 0 {
		t.Errorf("no expression: got %+v", es)
	}
	es = GHAExpressions("github.event.comment.author_association == 'OWNER'", true)
	if len(es) != 1 || len(es[0].Contexts) != 1 || es[0].Contexts[0].Path != "github.event.comment.author_association" || es[0].Untrusted {
		t.Errorf("bare if: got %+v", es)
	}
	for _, bad := range []string{"echo ${{ 'open }}", "echo ${{ github.sha", "${{ a + b }}"} {
		es := GHAExpressions(bad, false)
		if len(es) != 1 || !es[0].Unparsed || !es[0].Untrusted {
			t.Errorf("GHAExpressions(%q): got %+v, want one unparsed untrusted expression", bad, es)
		}
	}
	es = GHAExpressions("${{ needs.a.outputs.t }} ${{ steps.b.outputs.u }}", false)
	if len(es) != 2 || !es[0].Contexts[0].NotFollowed || !es[1].Contexts[0].NotFollowed {
		t.Errorf("outputs: got %+v, want NotFollowed references", es)
	}
}

// analyseJob parses a workflow and analyses its job "j".
func analyseJob(t *testing.T, src string) GHAJobExprs {
	t.Helper()
	doc, diags := YAML(context.Background(), Input{Unit: "local/acme", Path: workflowPath, Data: []byte(src)})
	if doc == nil || doc.Root == nil {
		t.Fatalf("parse: %v", diags)
	}
	job := yamlMember(yamlMember(doc.Root, "jobs"), "j")
	if job == nil {
		t.Fatal("no job j")
	}
	return AnalyzeGHAJob(doc.Root, job)
}

// fieldOf returns the named field of step i (-1 = the job).
func fieldOf(t *testing.T, a GHAJobExprs, step int, name string) GHAField {
	t.Helper()
	fields := a.Fields
	if step >= 0 {
		if step >= len(a.Steps) {
			t.Fatalf("no step %d in %+v", step, a)
		}
		fields = a.Steps[step].Fields
	}
	for _, f := range fields {
		if f.Field == name {
			return f
		}
	}
	t.Fatalf("no field %s of step %d in %+v", name, step, fields)
	return GHAField{}
}

// TestGHAEnvHop is acceptance criterion 2 and definition 6's one hop of env.
func TestGHAEnvHop(t *testing.T) {
	a := analyseJob(t, `on: issues
env:
  WF: ${{ github.event.issue.body }}
jobs:
  j:
    if: github.event.issue.title != ''
    env:
      JOBT: ${{ github.head_ref }}
      SAFE: ${{ github.sha }}
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
      - run: echo "${JOBT}" $SAFE
      - run: echo $TITLE
      - with:
          prompt: ${{ env.WF }}
          other: ${{ matrix.os }}
      - env:
          WF: fixed
        run: echo $WF
      - env:
          X: ${{ env.JOBT }}
        run: echo $X
      - run: echo ${{ github.event.pull_request.body }} $JOBT
      - shell: pwsh
        run: echo $env:JOBT
`)
	type row struct {
		step            int
		field, sink     string
		tainted, viaEnv bool
		env             []string
	}
	for _, r := range []row{
		{-1, "if", SinkIf, true, false, nil},
		{-1, "env.JOBT", SinkEnv, true, false, nil},
		{-1, "env.SAFE", SinkEnv, false, false, nil},
		{0, "env.TITLE", SinkEnv, true, false, nil},
		{0, "run", SinkRun, true, true, []string{"TITLE"}},
		{1, "run", SinkRun, true, true, []string{"JOBT"}},
		{2, "run", SinkRun, true, true, []string{"TITLE"}}, // same-job step definition
		{3, "with.prompt", SinkPrompt, true, true, []string{"WF"}},
		{3, "with.other", SinkWith, false, false, nil},  // matrix is trusted (definition 8)
		{4, "run", SinkRun, true, true, []string{"WF"}}, // fixed override cannot clear taint
		{5, "env.X", SinkEnv, true, true, []string{"JOBT"}},
		{5, "run", SinkRun, false, false, nil}, // one hop only
		{6, "run", SinkRun, true, false, []string{"JOBT"}},
		{7, "run", SinkRun, true, true, []string{"JOBT"}},
	} {
		f := fieldOf(t, a, r.step, r.field)
		if f.Sink != r.sink || f.Tainted != r.tainted || f.ViaEnv != r.viaEnv || !reflect.DeepEqual(f.TaintEnv, r.env) {
			t.Errorf("step %d %s: sink %q tainted %v via_env %v env %v, want %q %v %v %v",
				r.step, r.field, f.Sink, f.Tainted, f.ViaEnv, f.TaintEnv, r.sink, r.tainted, r.viaEnv, r.env)
		}
	}
	if f := fieldOf(t, a, 0, "run"); f.Pos.Line != 13 {
		t.Errorf("run position: line %d, want 13", f.Pos.Line)
	}
}

// TestGHAEnvHopSameJob covers definition 6's job-wide union of direct env
// sources, irrespective of declaration order or fixed-value overrides.
func TestGHAEnvHopSameJob(t *testing.T) {
	a := analyseJob(t, `on: issues
env:
  WF: ${{ github.event.issue.body }}
jobs:
  other:
    env:
      OTHER_JOB: ${{ github.head_ref }}
    steps:
      - env:
          OTHER_STEP: ${{ github.head_ref }}
        run: echo $OTHER_STEP
  j:
    if: env.STEP != ''
    env:
      WF: fixed
      JOBT: ${{ github.head_ref }}
      STEP: fixed
    steps:
      - run: echo $STEP ${STEP} ${{ env.STEP }}
      - env:
          STEP: ${{ github.event.issue.title }}
          JOBT: fixed
        run: echo $WF $JOBT $STEP
      - env:
          STEP: fixed
        run: echo $STEP ${STEP} ${{ env.STEP }}
        if: env.STEP != ''
        with:
          prompt: ${{ env.STEP }}
      - env:
          INDIRECT: ${{ env.STEP }}
        run: echo $INDIRECT ${{ env.INDIRECT }}
      - run: echo $OTHER_JOB ${OTHER_STEP} ${{ env.OTHER_STEP }}
`)
	for _, tt := range []struct {
		name  string
		step  int
		field string
		envs  []string
	}{
		{"job condition", -1, "if", []string{"STEP"}},
		{"before step definition", 0, "run", []string{"STEP"}},
		{"workflow and job overrides", 1, "run", []string{"JOBT", "STEP", "WF"}},
		{"after step definition and override", 2, "run", []string{"STEP"}},
		{"sibling condition", 2, "if", []string{"STEP"}},
		{"sibling prompt", 2, "with.prompt", []string{"STEP"}},
		{"indirect definition", 3, "env.INDIRECT", []string{"STEP"}},
		{"one hop only", 3, "run", nil},
		{"other job isolated", 4, "run", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := fieldOf(t, a, tt.step, tt.field)
			if diff := cmp.Diff(tt.envs, f.TaintEnv); diff != "" {
				t.Errorf("tainted env (-want +got):\n%s", diff)
			}
			wantTaint := len(tt.envs) > 0
			if f.Tainted != wantTaint || f.ViaEnv != wantTaint {
				t.Errorf("tainted=%v via_env=%v, want both %v", f.Tainted, f.ViaEnv, wantTaint)
			}
		})
	}
}

// TestGHASinks: the agent inputs of definition 6's detector map to prompt
// and args; outputs are recorded as not followed (definition 9).
func TestGHASinks(t *testing.T) {
	a := analyseJob(t, `on: pull_request_target
jobs:
  j:
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: ${{ github.event.pull_request.body }}
          prompt-file: p.md
          claude_args: --x
          settings: '{}'
      - run: echo ${{ steps.a.outputs.title }}
`)
	for name, sink := range map[string]string{"with.prompt": SinkPrompt, "with.prompt-file": SinkPrompt, "with.claude_args": SinkArgs, "with.settings": SinkArgs} {
		if f := fieldOf(t, a, 0, name); f.Sink != sink {
			t.Errorf("%s: sink %q, want %q", name, f.Sink, sink)
		}
	}
	if f := fieldOf(t, a, 0, "with.prompt"); !f.Tainted || f.ViaEnv {
		t.Errorf("direct prompt: %+v, want tainted not via env", f)
	}
	if f := fieldOf(t, a, 1, "run"); f.Tainted || !f.NotFollowed {
		t.Errorf("outputs: %+v, want untainted and not followed", f)
	}
	if !strings.Contains(GHALimitNotFollowed, "outputs") {
		t.Errorf("limit text %q does not name outputs", GHALimitNotFollowed)
	}
}

// TestGHAWithSinkCase: action input ids are case-insensitive (INPUT_<UPPER>),
// so the sink mapping ignores case.
func TestGHAWithSinkCase(t *testing.T) {
	a := analyseJob(t, `on: issues
jobs:
  j:
    steps:
      - with:
          PROMPT: ${{ github.event.issue.body }}
          Claude_Args: --x
          Prompt-File: p.md
`)
	for name, sink := range map[string]string{"with.PROMPT": SinkPrompt, "with.Claude_Args": SinkArgs, "with.Prompt-File": SinkPrompt} {
		if f := fieldOf(t, a, 0, name); f.Sink != sink {
			t.Errorf("%s: sink %q, want %q", name, f.Sink, sink)
		}
	}
}

// TestGHABareIfWithTemplate: an if that mixes a bare condition with ${{ }}
// keeps the references outside the braces.
func TestGHABareIfWithTemplate(t *testing.T) {
	var paths []string
	for _, e := range GHAExpressions(`contains(github.event.issue.title, 'x') && '${{ github.sha }}'`, true) {
		for _, c := range e.Contexts {
			paths = append(paths, c.Path)
		}
	}
	slices.Sort(paths)
	if diff := cmp.Diff([]string{"github.event.issue.title", "github.sha"}, paths); diff != "" {
		t.Errorf("paths (-want +got):\n%s", diff)
	}
	if got := GHAExpressions(`${{ github.sha }}`, true); len(got) != 1 || got[0].Untrusted {
		t.Errorf("wrapped if: %+v, want one trusted expression", got)
	}
	a := analyseJob(t, `on: issues
jobs:
  j:
    if: contains(github.event.issue.title, 'x') && '${{ github.sha }}'
    steps:
      - run: echo
`)
	if f := fieldOf(t, a, -1, "if"); !f.Tainted {
		t.Errorf("mixed if: %+v, want tainted", f)
	}
}

// TestGHAWorkflowEnvFields: workflow-level env.* fields are recorded with
// their field and sink.
func TestGHAWorkflowEnvFields(t *testing.T) {
	a := analyseJob(t, `on: issues
env:
  WF: ${{ github.event.issue.body }}
  SAFE: ${{ github.sha }}
jobs:
  j:
    steps:
      - run: echo
`)
	var got []string
	for _, f := range a.WorkflowEnv {
		got = append(got, fmt.Sprintf("%s %s %v", f.Field, f.Sink, f.Tainted))
	}
	if diff := cmp.Diff([]string{"env.WF env true", "env.SAFE env false"}, got); diff != "" {
		t.Errorf("workflow env fields (-want +got):\n%s", diff)
	}
}

// TestGHAEnvScalar: an env given as one expression is an unknown scope; when
// the expression is untrusted or the shape is not a mapping, every variable
// use is tainted (fail closed).
func TestGHAEnvScalar(t *testing.T) {
	for _, tt := range []struct {
		name, job string
		tainted   bool
	}{
		{"untrusted job env", "    env: ${{ fromJSON(github.event.issue.body) }}\n    steps:\n      - run: echo $X\n", true},
		{"untrusted step env", "    steps:\n      - env: ${{ fromJSON(github.event.issue.body) }}\n        run: echo ok\n      - run: echo ${X}\n", true},
		{"unparsed env", "    env: ${{ fromJSON(\n    steps:\n      - run: echo $X\n", true},
		{"not a mapping", "    env: [a]\n    steps:\n      - run: echo $X\n", true},
		{"trusted job env", "    env: ${{ fromJSON(vars.E) }}\n    steps:\n      - run: echo $X\n", false},
		{"empty env", "    env:\n    steps:\n      - run: echo $X\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := analyseJob(t, "on: issues\njobs:\n  j:\n"+tt.job)
			f := a.Steps[len(a.Steps)-1].Fields[0]
			if f.Tainted != tt.tainted || f.ViaEnv != tt.tainted {
				t.Errorf("run: %+v, want tainted=via_env=%v", f, tt.tainted)
			}
		})
	}
	a := analyseJob(t, "on: issues\njobs:\n  j:\n    env: ${{ fromJSON(github.event.issue.body) }}\n    steps:\n      - run: echo\n")
	if f := fieldOf(t, a, -1, "env"); f.Sink != SinkEnv || !f.Tainted {
		t.Errorf("scalar env field: %+v, want sink env, tainted", f)
	}
}

// FuzzGHAExpression is acceptance criterion 4: no panic, bounded time, and
// an unparsed expression is always untrusted.
func FuzzGHAExpression(f *testing.F) {
	for _, seed := range []string{
		"${{ github.event.issue.title }}", "${{ format('{0}', github.head_ref) }}", "${{ toJSON(github.event) }}",
		"echo ${{ 'a''b' }} ${{", "${{ x[0][", "${{ a.*.b[inputs.c] }}", "$TITLE ${X} $env:Y", "}}${{}}", "${{ -1.e5 }}",
		"${{ fromJSON('[1]')[0] }}", "${{ !(a) && b || c <= d }}",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		start := time.Now()
		for _, bare := range []bool{false, true} {
			for _, e := range GHAExpressions(s, bare) {
				if e.Unparsed && !e.Untrusted {
					t.Fatalf("unparsed but trusted: %+v", e)
				}
				for _, c := range e.Contexts {
					if c.Path == "" {
						t.Fatalf("empty context path in %+v", e)
					}
				}
			}
		}
		_, _ = LexGHAExpression(s)
		src := "on: issues\njobs:\n  j:\n    env:\n      A: " + quoteYAML(s) + "\n    steps:\n      - run: " + quoteYAML(s) + "\n"
		if doc, _ := YAML(context.Background(), Input{Path: workflowPath, Data: []byte(src)}); doc != nil && doc.Root != nil {
			AnalyzeGHAJob(doc.Root, yamlMember(yamlMember(doc.Root, "jobs"), "j"))
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("analysis took %v", elapsed)
		}
	})
}

// quoteYAML returns s as a single-quoted YAML scalar on one line.
func quoteYAML(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ", "'", "''").Replace(s)
	return "'" + s + "'"
}
