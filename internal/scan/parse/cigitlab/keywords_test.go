// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// parseFiles parses the entry file of files; the others are its unit.
func parseFiles(files map[string]string) parse.Produced {
	return Parse(context.Background(), Input{
		Unit: testUnit, Path: entryFile, Data: []byte(files[entryFile]),
		ReadFile: func(_ context.Context, p string, _ int64) ([]byte, error) {
			if data, ok := files[p]; ok {
				return []byte(data), nil
			}
			return nil, fs.ErrNotExist
		},
	})
}

// A job of run: steps has commands that the model does not hold: it has an
// Unknown step, so that it never reads as a job without commands.
func TestRunStepsAreUnknown(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseText(`.base:
  run:
    - name: a
      script: echo hidden
job:
  extends: .base
empty:
  run:
plain:
  script: [echo]
`))
	diff(t, "run: steps", stepLines(nodes, "job"), []string{entryFile + "|run|<unknown>"})
	diff(t, "null run:", stepLines(nodes, "empty"), []string{})
	diff(t, "script: only", stepLines(nodes, "plain"), []string{entryFile + "|script|echo"})
}

// The lines of hooks:pre_get_sources_script are steps before the others,
// taken from the job or from default:, and named by the file that has them.
func TestPreGetSourcesScript(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseFiles(map[string]string{
		entryFile: `include: ci/base.yml
default:
  hooks:
    pre_get_sources_script: [echo default]
own:
  hooks:
    pre_get_sources_script:
      - echo one
      - !reference [.x, y]
  before_script: [echo before]
  script: [echo own]
inherits:
  script: [echo inherits]
extended:
  extends: .base
  hooks: {}
  script: [echo extended]
`,
		"ci/base.yml": `.base:
  hooks:
    pre_get_sources_script: echo base
`,
	}))
	const phase = "|pre_get_sources_script|"
	diff(t, "own", stepLines(nodes, "own"), []string{
		entryFile + phase + "echo one", entryFile + phase + "<unknown>",
		entryFile + "|before_script|echo before", entryFile + "|script|echo own",
	})
	diff(t, "inherits", stepLines(nodes, "inherits"), []string{entryFile + phase + "echo default", entryFile + "|script|echo inherits"})
	diff(t, "extended", stepLines(nodes, "extended"), []string{"ci/base.yml" + phase + "echo base", entryFile + "|script|echo extended"})
}

// A variable of parallel:matrix has one value per generated job: its name is
// in the model with an Unknown value; a declared variable keeps its value.
func TestMatrixVariablesAreUnknown(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseText(`job:
  variables:
    DECLARED: value
  parallel:
    matrix:
      - PROVIDER: aws
        STACK: [a, b]
      - PROVIDER: gcp
        DECLARED: [x]
  script: [echo]
count:
  parallel: 3
  script: [echo]
`))
	unknown := map[string]any{"$unknown": "ci_matrix_value"}
	diff(t, "matrix", env(jobNode(t, nodes, "job")), any(map[string]any{"DECLARED": "value", "PROVIDER": unknown, "STACK": unknown}))
	diff(t, "parallel: number", env(jobNode(t, nodes, "count")), any(map[string]any{}))
}

// A local include that exists but may not be read has a diagnostic beside
// its unresolved reference; an absent one has only the reference.
func TestPermissionDeniedInclude(t *testing.T) {
	t.Parallel()
	out := Parse(context.Background(), Input{
		Unit: testUnit, Path: entryFile, Data: []byte("include: [ci/denied.yml, ci/absent.yml]\n"),
		ReadFile: func(_ context.Context, p string, _ int64) ([]byte, error) {
			err := fs.ErrNotExist
			if p == "ci/denied.yml" {
				err = fs.ErrPermission
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: err}
		},
	})
	diff(t, "includes", refLines(pipelineNode(t, renderNodes(out))["includes"]), []string{
		"local|ci/denied.yml|<unknown>|false|unreadable", "local|ci/absent.yml|<unknown>|false|not_found",
	})
	diff(t, "diagnostics", diagLines(out), []string{"permission_denied|ci/denied.yml|a local include could not be opened"})
}

// The pin of a component follows the version after @. A release candidate
// is one version of the component, not a moving reference.
func TestComponentPins(t *testing.T) {
	t.Parallel()
	for version, pin := range map[string]string{
		"@1.2.3": "exact_version", "@1.2.3-rc.1": "exact_version", "@1.2.3+build.5": "exact_version",
		"@1.2": "range", "@1": "range", "@~latest": "range",
		"@main": "none", "@1.2-rc.1": "none", "@1.2.3-": "none", "@1.2.3-a b": "none", "": "none",
		"@" + strings.Repeat("a1", 20): "commit", "@1.2.3-$SUFFIX": "<unknown>",
	} {
		target := "gitlab.example.com/acme/components/scan" + version
		out := parseText("include:\n  - component: \"" + target + "\"\n")
		diff(t, version, refLines(pipelineNode(t, renderNodes(out))["includes"]), []string{"component|" + target + "|" + pin + "|false|external"})
	}
}

// A job that several files define belongs to the last one that does, with
// the position it has there; its steps belong to the file of their script.
func TestJobOfSeveralFiles(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseFiles(map[string]string{
		entryFile:  "include: [ci/a.yml, ci/b.yml]\n",
		"ci/a.yml": "job:\n  script: [echo a]\n",
		"ci/b.yml": "# one\n# two\njob:\n  stage: test\n",
	}))
	job := jobNode(t, nodes, "job")
	diff(t, "file", job["file"], any("ci/b.yml"))
	diff(t, "position", job["position"], any(map[string]any{"line": float64(3), "column": float64(1)}))
	diff(t, "steps", stepLines(nodes, "job"), []string{"ci/a.yml|script|echo a"})
}

// A value that many jobs inherit is converted, and so checked for a
// credential, once per parse: a second build reads every one of its uses
// from the values of the first.
func TestInheritedValueIsConvertedOnce(t *testing.T) {
	t.Parallel()
	const jobs = 20
	var b strings.Builder
	b.WriteString("variables:\n  SHARED: inherited\n.base:\n  script: [inherited]\n")
	for i := range jobs {
		fmt.Fprintf(&b, "job%d:\n  extends: .base\n", i)
	}
	l := newLoader(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(b.String())})
	root, ok := l.load(entryFile, l.in.Data, []string{entryFile})
	if !ok || len(l.build(root)) != 1+2*jobs {
		t.Fatalf("pipeline not built: %+v", l.diags)
	}
	converted := 0
	for v := range l.values {
		if v.Text == "inherited" {
			converted++
			l.values[v] = str("from the first build")
		}
	}
	diff(t, "values converted", converted, 2)
	uses := 0
	for _, n := range renderNodes(parse.Produced{Nodes: l.build(root)}) {
		switch n["kind"] {
		case model.KindCIJob:
			diff(t, "variable", env(n), any(map[string]any{"SHARED": "from the first build"}))
			uses++
		case model.KindCIStep:
			diff(t, "script line", n["run"], any("from the first build"))
			uses++
		}
	}
	diff(t, "uses", uses, 2*jobs)
}

// The work budget refuses expansion bombs, not large pipelines: a thousand
// jobs that share a template, a hundred variables and rules stay below half
// of it.
func TestLargePipelineIsWithinTheWorkBudget(t *testing.T) {
	t.Parallel()
	const jobs, vars = 1000, 100
	var b strings.Builder
	b.WriteString("variables:\n")
	for i := range vars {
		fmt.Fprintf(&b, "  VAR_%d: value\n", i)
	}
	b.WriteString(".base:\n  image: alpine:3.20\n  rules:\n    - if: $CI_COMMIT_BRANCH\n    - if: $CI_COMMIT_TAG\n  variables:\n")
	for i := range vars / 4 {
		fmt.Fprintf(&b, "    BASE_%d: value\n", i)
	}
	for i := range jobs {
		fmt.Fprintf(&b, "job%d:\n  extends: .base\n  variables:\n    OWN: value\n  script: [echo a, echo b, echo c]\n", i)
	}
	l := newLoader(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(b.String())})
	root, ok := l.load(entryFile, l.in.Data, []string{entryFile})
	if !ok {
		t.Fatalf("not loaded: %+v", l.diags)
	}
	nodes := l.build(root)
	if l.failed != nil || len(l.diags) != 0 {
		t.Fatalf("refused: %+v %+v", l.failed, l.diags)
	}
	diff(t, "nodes", len(nodes), 1+jobs*4)
	t.Logf("work: %d of %d", l.work, maxWork)
	if l.work > maxWork/2 {
		t.Errorf("work = %d, more than half of the budget %d", l.work, maxWork)
	}
}
