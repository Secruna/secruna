// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestGHAInterpolationShell covers the ways a script names an env variable and
// the parts of a script that are the agent's prompt. Quotes and escapes do not
// clear a use: a nested shell may still expand it.
func TestGHAInterpolationShell(t *testing.T) {
	const body = "github.event.issue.body"
	for _, tc := range []struct{ name, run, sink string }{
		{"default value", `claude -p "${BODY:-none}"`, "prompt"},
		{"nested default", `claude -p "${OTHER:-${BODY}}"`, "prompt"},
		{"substitution", `claude -p "${BODY//a/b}"`, "prompt"},
		{"single quoted", `claude -p '$BODY'`, "prompt"},
		{"escaped", `claude -p "\$BODY"`, "prompt"},
		{"nested shell", `claude -p x; sh -c 'echo "$BODY"'`, "run"},
		{"powershell", `claude -p "$env:BODY"`, "prompt"},
		{"powershell case", `claude -p "$Env:body"`, "prompt"},
		{"powershell braces", `claude -p "${env:BODY}"`, "prompt"},
		{"long option", `claude --print "$BODY"`, "prompt"},
		{"option with value", `gemini --prompt="$BODY"`, "prompt"},
		{"subcommand", `codex exec "$BODY"`, "prompt"},
		{"subcommand option value", `codex exec --model "$BODY" fixed`, "run"},
		{"program path", `/usr/local/bin/claude -p "$BODY"`, "prompt"},
		{"other argument", `claude -p fixed --model "$BODY"`, "run"},
		{"other command", `claude -p fixed; echo "$BODY"`, "run"},
		{"longer name", `claude -p "$BODY_FILE"; echo "$BODY"`, "run"},
		{"property index", `claude -p "${{ env['BODY'] }}"`, "prompt"},
		{"function", `claude -p "${{ format('{0}', env.BODY) }}"`, "prompt"},
		{"all variables", `claude -p "${{ toJSON(env) }}"`, "prompt"},
		{"computed variable", `claude -p "${{ env[matrix.name] }}"`, "prompt"},
		{"expression elsewhere", `claude -p "${{ github.sha }}"; echo "${{ env.BODY }}"`, "run"},
		{"placeholder text", `claude -p "@SECRUNA_EXPR_0@"; echo "${{ env.BODY }}"`, "run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := "      - run: |\n          " + tc.run + "\n        env: {BODY: '${{ " + body + " }}'}\n"
			out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, "issues", "", steps))
			want := []interpolationHit{{body, body, "run", tc.sink, true, false}}
			if d := cmp.Diff(want, interpolationHits(out), cmp.AllowUnexported(interpolationHit{})); d != "" || len(out.Unassessed) != 0 {
				t.Errorf("unassessed=%v hits (-want +got):\n%s", out.Unassessed, d)
			}
		})
	}
}

// TestGHAInterpolationMultiple reports each context of each expression with
// the sink that expression reaches.
func TestGHAInterpolationMultiple(t *testing.T) {
	const both = "format('{0}{1}', github.event.issue.title, github.event.issue.body)"
	out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, "issues", "",
		"      - run: |\n          claude -p \"${{ "+both+" }}\"\n          echo \"${{ github.head_ref }} ${{ github.head_ref }}\"\n"))
	want := []interpolationHit{
		{both, "github.event.issue.body", "run", "prompt", false, false},
		{both, "github.event.issue.title", "run", "prompt", false, false},
		{"github.head_ref", "github.head_ref", "run", "run", false, false},
	}
	if d := cmp.Diff(want, interpolationHits(out), cmp.AllowUnexported(interpolationHit{})); d != "" || len(out.Unassessed) != 0 {
		t.Errorf("unassessed=%v hits (-want +got):\n%s", out.Unassessed, d)
	}
}

// TestGHAInterpolationEnvParity keeps the detector's reading of an env
// definition equal to the parser's reading of the same expression in place.
func TestGHAInterpolationEnvParity(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want []string
		bad  bool
	}{
		{"github.event.commits[0].message", []string{"github.event.commits.*.message"}, false},
		{"github.event.commits[*].message", []string{"github.event.commits.*.message"}, false},
		{"join(github.event.commits.*.message)", []string{"github.event.commits.*.message"}, false},
		{"GitHub['Event']['issue'].Title", []string{"github.event.issue.title"}, false},
		{"github.event[github.head_ref].body", []string{"github.event.*", "github.head_ref"}, false},
		{"toJSON(github.event)", []string{"github.event"}, false},
		{"format('{0} it''s }}', github.head_ref)", []string{"github.head_ref"}, false},
		{"github.event.issue.number <= 3 && github.head_ref", []string{"github.head_ref"}, false},
		{"github.run_number >= -1.5e+3 || github.sha", nil, false},
		{"vars.github", nil, false},
		{"steps.github.outputs.event", nil, false},
		{"steps.my-github.outputs.x", nil, false},
		{"'github.head_ref'", nil, false},
		{"github.head_ref + 1", nil, true},
		{"github.head_ref \"x\"", nil, true},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			block := "|-\n            ${{ " + tc.expr + " }}\n"
			agent := "      - uses: openai/codex-action@v1\n        with:\n          prompt: "
			for _, in := range []struct {
				name, steps string
				via         bool
			}{
				{"direct", agent + block, false},
				{"env", agent + "${{ env.BODY }}\n        env:\n          BODY: " + block, true},
			} {
				out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, "issues", "", in.steps))
				var got []string
				for _, h := range interpolationHits(out) {
					got = append(got, h.context)
					if h.expression != tc.expr || h.via != in.via {
						t.Errorf("%s: hit %+v", in.name, h)
					}
				}
				if d := cmp.Diff(tc.want, got); d != "" || (len(out.Unassessed) > 0) != tc.bad {
					t.Errorf("%s: unassessed=%v contexts (-want +got):\n%s", in.name, out.Unassessed, d)
				}
			}
		})
	}
}

// TestGHAInterpolationScope proves which env definitions reach a step.
func TestGHAInterpolationScope(t *testing.T) {
	const (
		body   = "github.event.issue.body"
		envDef = "env: {BODY: '${{ " + body + " }}'}\n"
		agent  = "      - run: claude -p \"$BODY\"\n"
		noop   = "      - run: echo\n"
		action = ".github/actions/ask/action.yml"
		ask    = "      - uses: ./.github/actions/ask\n"
		called = ".github/workflows/called.yml"
		call   = "on: issues\njobs:\n  a:\n    uses: ./" + called + "\n"
	)
	composite := map[string]string{action: "runs:\n  using: composite\n  steps:\n    - run: claude -p \"$BODY\"\n      shell: bash\n"}
	via := interpolationHit{body, body, "run", "prompt", true, false}
	job := func(name, env, steps string) string { return "  " + name + ":\n" + env + "    steps:\n" + steps }
	for _, tc := range []struct {
		name       string
		files      map[string]string
		docs       []string
		want       []interpolationHit
		unassessed int
	}{
		{"job env", nil, []string{"on: issues\njobs:\n" + job("a", "    "+envDef, agent)}, []interpolationHit{via}, 0},
		{"job env overrides workflow env", nil, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "    env: {BODY: fixed}\n", agent)}, nil, 0},
		{"env of another job", nil, []string{"on: issues\njobs:\n" + job("a", "    "+envDef, noop) + job("b", "", agent)}, nil, 0},
		{"env of another step", nil, []string{"on: issues\njobs:\n" + job("a", "", noop+"        "+envDef+agent)}, nil, 0},
		{"env of another workflow", nil, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "", noop), "on: issues\njobs:\n" + job("a", "", agent)}, nil, 0},
		{"two jobs", nil, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "", agent) + job("b", "", agent)}, []interpolationHit{via, via}, 0},
		{"one hop only", nil, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "", "      - run: claude -p \"$COPY\"\n        env: {COPY: '${{ env.BODY }}'}\n")}, nil, 0},
		{"scalars that hold no text", nil, []string{"on: issues\nenv: {N: 3, B: true, E: }\njobs:\n" + job("a", "", "      - run: claude -p \"$N $B $E\"\n")}, nil, 0},
		{"composite inherits workflow env", composite, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "", ask)}, []interpolationHit{via}, 0},
		{"composite inherits calling step env", composite, []string{"on: issues\njobs:\n" + job("a", "", ask+"        "+envDef)}, []interpolationHit{via}, 0},
		{"calling step overrides", composite, []string{"on: issues\n" + envDef + "jobs:\n" + job("a", "", ask+"        env: {BODY: fixed}\n")}, nil, 0},
		{"called workflow has no caller env", map[string]string{called: "on: workflow_call\njobs:\n" + job("x", "", agent)}, []string{strings.Replace(call, "jobs:", envDef+"jobs:", 1)}, nil, 0},
		{"called workflow env", map[string]string{called: "on: workflow_call\n" + envDef + "jobs:\n" + job("x", "", "      - run: claude -p \"${{ env.BODY }}\"\n")}, []string{call}, []interpolationHit{via}, 0},
		{"called workflow job env", map[string]string{called: "on: workflow_call\njobs:\n" + job("x", "    "+envDef, agent)}, []string{call}, []interpolationHit{via}, 0},
		{"called workflow does not define the name", map[string]string{called: "on: workflow_call\njobs:\n" + job("x", "", "      - run: claude -p \"${{ env.BODY }}\"\n")}, []string{call}, nil, 0},
		{"called workflow env is no mapping", map[string]string{called: "on: workflow_call\nenv: '${{ inputs.env }}'\njobs:\n" + job("x", "", agent)}, []string{call}, nil, 1},
		{"called workflow step env", map[string]string{called: "on: workflow_call\njobs:\n" + job("x", "", agent+"        "+envDef)}, []string{call}, []interpolationHit{via}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInputs(t, tc.files, tc.docs...))
			if d := cmp.Diff(tc.want, interpolationHits(out), cmp.AllowUnexported(interpolationHit{})); d != "" || len(out.Unassessed) != tc.unassessed {
				t.Errorf("unassessed=%v hits (-want +got):\n%s", out.Unassessed, d)
			}
		})
	}
}

// TestGHAInterpolationUnknownShapes replaces each field the detector reads by
// Unknown, by a value of another kind and by nothing: none may read as clean.
func TestGHAInterpolationUnknownShapes(t *testing.T) {
	steps := "      - uses: openai/codex-action@v1\n        with: {prompt: fixed}\n"
	unknown, integer := model.NewUnknown("input_unparsed", model.Loc{}), model.NewInt(1, model.Loc{})
	for _, f := range []struct{ kind, field string }{
		{"workflow", "trigger_classes"},
		{"workflow", "env"},
		{"job", "env"},
		{"job", "agent_steps"},
		{"step", "job"},
		{"step", "env"},
		{"step", "is_agent"},
		{"step", "expressions"},
		{"step", "with"},
	} {
		for _, shape := range []struct {
			name  string
			value *model.Value
		}{{"unknown", &unknown}, {"integer", &integer}, {"absent", nil}} {
			t.Run(f.kind+"."+f.field+" "+shape.name, func(t *testing.T) {
				in := interpolationInput(t, "issues", "", steps)
				nodes := in.Nodes.Nodes()
				for i := range nodes {
					if nodes[i].Kind != f.kind {
						continue
					}
					at := slices.IndexFunc(nodes[i].Fields, func(m model.Member) bool { return m.Key == f.field })
					if at < 0 {
						t.Fatalf("no field %s", f.field)
					}
					if shape.value == nil {
						nodes[i].Fields = slices.Delete(nodes[i].Fields, at, at+1)
					} else {
						nodes[i].Fields[at].Value = *shape.value
					}
				}
				in.Nodes = model.NewIndex(nodes...)
				if out := dettest.Run(t, rules.GHAInterpolation{}, in); len(out.Unassessed) != 1 {
					t.Errorf("result=%+v", out)
				}
			})
		}
	}
}

// TestGHAInterpolationRedactedRun: the model keeps no text of a script that
// holds a secret, so its shell variables cannot be read.
func TestGHAInterpolationRedactedRun(t *testing.T) {
	in := interpolationInput(t, "issues", "", "      - run: claude -p \"$BODY\"\n        env: {BODY: '${{ github.event.issue.body }}'}\n")
	nodes := in.Nodes.Nodes()
	for i, n := range nodes {
		for j, f := range n.Fields {
			if n.Kind == "step" && f.Key == "run" {
				v := model.NewString("ghp_"+strings.Repeat("a1B2", 9), "token", model.Loc{})
				if _, ok := v.Secret(); !ok {
					t.Fatal("fixture is not read as a secret")
				}
				nodes[i].Fields[j].Value = v
			}
		}
	}
	in.Nodes = model.NewIndex(nodes...)
	if out := dettest.Run(t, rules.GHAInterpolation{}, in); len(out.Unassessed) != 1 {
		t.Errorf("result=%+v", out)
	}
}

// TestGHAInterpolationRedactedEnv: the model keeps no text of an env value that
// holds a secret, so an expression beside the secret cannot be read.
func TestGHAInterpolationRedactedEnv(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	out := dettest.Run(t, rules.GHAInterpolation{}, interpolationInput(t, "issues", "",
		"      - run: claude -p \"$BODY\"\n        env: {BODY: '"+token+" ${{ github.event.issue.body }}'}\n"))
	if len(out.Hits) != 0 || len(out.Unassessed) != 1 {
		t.Errorf("hits=%d unassessed=%v", len(out.Hits), out.Unassessed)
	}
}

func TestGHAInterpolationCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	in := interpolationInput(t, "issues", "", "      - run: claude -p '${{ github.event.issue.body }}'\n")
	if out, err := (rules.GHAInterpolation{}).Detect(ctx, in); !errors.Is(err, context.Canceled) || len(out.Hits) != 0 {
		t.Errorf("out=%+v err=%v", out, err)
	}
}

// TestGHAInterpolationManyExpressions runs one script with as many
// expressions as the parser reads and a workflow with many jobs.
func TestGHAInterpolationManyExpressions(t *testing.T) {
	const jobCount = 300
	var run, jobs strings.Builder
	for i := range parse.MaxGHAExprsPerField {
		fmt.Fprintf(&run, " ${{ github.event.commits[%d].message }}", i)
	}
	for i := range jobCount {
		fmt.Fprintf(&jobs, "  j%d:\n    steps:\n      - run: claude -p '${{ github.head_ref }}'\n", i)
	}
	in := interpolationInputs(t, nil, "on: issues\njobs:\n  a:\n    steps:\n      - run: |\n          claude -p \""+run.String()+"\"\n", "on: issues\njobs:\n"+jobs.String())
	out, err := rules.GHAInterpolation{}.Detect(t.Context(), in)
	if err != nil || len(out.Unassessed) != 0 || len(out.Hits) != parse.MaxGHAExprsPerField+jobCount {
		t.Fatalf("hits=%d unassessed=%v err=%v", len(out.Hits), out.Unassessed, err)
	}
	for _, h := range interpolationHits(out) {
		if h.sink != "prompt" {
			t.Fatalf("hit %+v", h)
		}
	}
}
