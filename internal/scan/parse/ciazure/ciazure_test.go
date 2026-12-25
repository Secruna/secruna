// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
)

// TestMain adds the flag -update, which rewrites the golden files of
// testdata from the model the parser produces.
func TestMain(m *testing.M) {
	flag.Bool("update", false, "rewrite the golden files of testdata")
	os.Exit(m.Run())
}

const rootPath = "azure-pipelines.yml"

// memFiles is a unit held in memory that records every path it is asked
// for: the file-access record of the tests.
type memFiles struct {
	files  map[string]string
	opened []string
}

func (m *memFiles) Open(name string) (io.ReadCloser, error) {
	m.opened = append(m.opened, name)
	s, ok := m.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

// outside reports paths that are not unit-relative on every supported OS.
func outside(opened []string) []string {
	var out []string
	for _, p := range opened {
		if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\:\x00") {
			out = append(out, p)
		}
	}
	return out
}

func TestOutsidePortablePaths(t *testing.T) {
	t.Parallel()
	unsafe := []string{
		"", ".", "..", "../escape.yml", "/escape.yml", "a/../../escape.yml",
		`..\escape.yml`, `a/..\..\escape.yml`, `C:\escape.yml`, "C:/escape.yml",
		"C:escape.yml", `\\example.test\share\escape.yml`, `\escape.yml`, "a.yml:stream",
	}
	opened := append([]string{rootPath, "templates/steps.yml", ".azure-pipelines/ci.yml"}, unsafe...)
	diff(t, "unsafe recorded paths", outside(opened), unsafe)
}

func run(root string, files ciazure.Files) parse.Produced {
	u := parse.UnitInput{ID: "unit", Kind: "repository"}
	f := parse.FileInput{Path: rootPath, Client: ciazure.Platform, Scope: model.ScopeProject, Format: "yaml", Data: []byte(root)}
	return ciazure.Model(context.Background(), u, f, files)
}

func nodesOf(p parse.Produced, kind string) []model.Node {
	var out []model.Node
	for _, n := range p.Nodes {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

// first returns the first node of the kind and fails the test without one.
func first(t *testing.T, p parse.Produced, kind string) model.Node {
	t.Helper()
	ns := nodesOf(p, kind)
	if len(ns) == 0 {
		t.Fatalf("no %s node; diagnostics %v", kind, p.Diagnostics)
	}
	return ns[0]
}

// at renders the field of n reached by path: Unknown as <unknown:reason>,
// everything else as JSON, a missing value as <missing>.
func at(n model.Node, path ...string) string {
	v := model.NewMap(n.Fields, model.Loc{})
	for _, p := range path {
		if v.Kind() == model.KindMap {
			var st model.Status
			if v, st = v.Get(p); st == model.StatusAbsent {
				return "<missing>"
			}
			continue
		}
		i, err := strconv.Atoi(p)
		if v.Kind() != model.KindList || err != nil || i >= v.Len() {
			return "<missing>"
		}
		v = v.Items()[i]
	}
	return v.String()
}

// triggers lists the triggers of n as name:trust.
func triggers(n model.Node) []string {
	v, _ := model.NewMap(n.Fields, model.Loc{}).Get("triggers")
	if v.Kind() != model.KindList {
		return []string{v.String()}
	}
	out := []string{}
	for _, tr := range v.Items() {
		name, _ := tr.Get("name")
		trust, _ := tr.Get("trust")
		s, _ := name.Str()
		ts, ok := trust.Str()
		if !ok {
			ts = "unknown"
		}
		out = append(out, s+":"+ts)
	}
	return out
}

func codes(p parse.Produced) []string {
	out := []string{}
	for _, d := range p.Diagnostics {
		out = append(out, string(d.Code)+" "+d.Path)
	}
	return out
}

// scripts lists the script text of every step, in order.
func scripts(p parse.Produced) []string {
	out := []string{}
	for _, n := range nodesOf(p, model.KindCIStep) {
		out = append(out, at(n, "script"))
	}
	return out
}

// references lists target and reason of the pipeline's unresolved templates.
func references(p parse.Produced) []string {
	out := []string{}
	for _, n := range nodesOf(p, model.KindCIPipeline) {
		v, _ := model.NewMap(n.Fields, model.Loc{}).Get("external_references")
		for _, r := range v.Items() {
			if kind, _ := r.Get("kind"); kind.String() != `"template"` {
				continue
			}
			target, _ := r.Get("target")
			reason, _ := r.Get("reason")
			resolved, _ := r.Get("resolved")
			out = append(out, target.String()+" "+reason.String()+" resolved="+resolved.String())
		}
	}
	return out
}

func diff(t *testing.T, what string, got, want any) {
	t.Helper()
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("%s (-want +got):\n%s", what, d)
	}
}

// trigger: and pr: set the trigger class; an absent key widens to every
// branch and every pull request, and pr: none leaves the class unknown
// because a branch policy outside the file can still build pull requests.
func TestTriggerClasses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, yaml string
		want       []string
	}{
		{"absent keys", "steps: []\n", []string{"IndividualCI:trusted", "PullRequest:fork"}},
		{"branch lists", "trigger: [main]\npr: [main]\nsteps: []\n", []string{"IndividualCI:trusted", "PullRequest:fork"}},
		{"none", "trigger: none\npr: none\nsteps: []\n", []string{"PullRequest:unknown"}},
		{"batch", "trigger: {batch: true, branches: {include: [main]}}\npr: none\nsteps: []\n", []string{"BatchedCI:trusted", "PullRequest:unknown"}},
		{"schedule", "trigger: none\nschedules: [{cron: '0 3 * * *'}]\nsteps: []\n", []string{"PullRequest:fork", "Schedule:trusted"}},
		{
			"resource trigger", "trigger: none\nresources: {pipelines: [{pipeline: up, source: acme, trigger: true}]}\nsteps: []\n",
			[]string{"PullRequest:fork", "ResourceTrigger:unknown"},
		},
		{"resource without trigger", "trigger: none\nresources: {pipelines: [{pipeline: up, source: acme}]}\nsteps: []\n", []string{"PullRequest:fork"}},
	} {
		p := run(tc.yaml, nil)
		pipelines := nodesOf(p, model.KindCIPipeline)
		if len(pipelines) != 1 {
			t.Fatalf("%s: %d pipeline nodes, want 1", tc.name, len(pipelines))
		}
		diff(t, tc.name, triggers(pipelines[0]), tc.want)
		if got := at(pipelines[0], "platform"); got != `"azure-pipelines"` {
			t.Errorf("%s: platform = %s", tc.name, got)
		}
	}
}

// A condition on Build.Reason narrows the triggers of a stage, a job or a
// step when it must hold (the whole condition or an argument of and); any
// other condition leaves the wider set.
func TestBuildReasonConditions(t *testing.T) {
	t.Parallel()
	both := []string{"IndividualCI:trusted", "PullRequest:fork"}
	for _, tc := range []struct {
		cond string
		want []string
	}{
		{"eq(variables['Build.Reason'], 'PullRequest')", []string{"PullRequest:fork"}},
		{"eq('PullRequest', variables['Build.Reason'])", []string{"PullRequest:fork"}},
		{"ne(variables['Build.Reason'], 'PullRequest')", []string{"IndividualCI:trusted"}},
		{"and(succeeded(), ne(variables['Build.Reason'], 'PullRequest'))", []string{"IndividualCI:trusted"}},
		{"and(succeeded(), and(eq(variables['Build.Reason'], 'IndividualCI'), true))", []string{"IndividualCI:trusted"}},
		{"in(variables['Build.Reason'], 'Manual', 'IndividualCI')", []string{"Manual:trusted", "IndividualCI:trusted"}},
		{"notIn(variables['Build.Reason'], 'IndividualCI', 'BatchedCI')", []string{"PullRequest:fork"}},
		{"EQ(Variables['build.reason'], 'pullrequest')", []string{"PullRequest:fork"}},
		{"eq(variables['Build.Reason'], 'Schedule')", []string{"Schedule:unknown"}},
		{"eq(variables['Build.Reason'], 'it''s')", []string{"it's:unknown"}},
		// Not narrowed: the comparison does not have to hold, or is not understood.
		{"or(eq(variables['Build.Reason'], 'Manual'), always())", both},
		{"not(eq(variables['Build.Reason'], 'PullRequest'))", both},
		// An exclusion in another spelling: narrowing would rely on comparisons ignoring case.
		{"ne(variables['Build.Reason'], 'pullrequest')", both},
		{"ne(variables['build.reason'], 'PullRequest')", both},
		{"eq(variables['Build.Reason'], variables['other'])", both},
		{"eq(variables['Build.Reason'], 'PullRequest'", both},
		{"eq(variables['Build.Reason'], 'PullRequest') trailing", both},
		{"$[ eq(variables['Build.Reason'], 'PullRequest') ]", both},
		{"succeeded()", both},
		// No run can satisfy it: Unknown, never an empty list.
		{"and(eq(variables['Build.Reason'], 'Manual'), ne(variables['Build.Reason'], 'Manual'))", []string{"<unknown:triggers_unparsed>"}},
	} {
		quoted, err := json.Marshal(tc.cond)
		if err != nil {
			t.Fatal(err)
		}
		for _, level := range []string{"stage", "job", "step"} {
			conds := map[string]string{"stage": "true", "job": "true", "step": "true"}
			conds[level] = string(quoted)
			p := run(fmt.Sprintf("stages:\n- stage: s\n  condition: %s\n  jobs:\n  - job: j\n    condition: %s\n    steps:\n    - script: x\n      condition: %s\n",
				conds["stage"], conds["job"], conds["step"]), nil)
			steps, jobs := nodesOf(p, model.KindCIStep), nodesOf(p, model.KindCIJob)
			if len(steps) != 1 || len(jobs) != 1 {
				t.Fatalf("%s at %s: %d jobs and %d steps, want 1 and 1", tc.cond, level, len(jobs), len(steps))
			}
			diff(t, tc.cond+" at "+level+": step", triggers(steps[0]), tc.want)
			if level != "step" {
				diff(t, tc.cond+" at "+level+": job", triggers(jobs[0]), tc.want)
			} else {
				diff(t, tc.cond+" at "+level+": job", triggers(jobs[0]), both)
			}
			diff(t, tc.cond+": pipeline", triggers(first(t, p, model.KindCIPipeline)), both)
		}
	}
}

// A task reference keeps its name, its version and its major version; the
// pin class says how much of the version the file fixes.
func TestTaskReferences(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ref, name, version, major, pin string
	}{
		{"Bash@3", `"Bash"`, `"3"`, `"3"`, `"range"`},
		{"acme.tools.Publish@0.3.1", `"acme.tools.Publish"`, `"0.3.1"`, `"0"`, `"exact_version"`},
		{"Unversioned", `"Unversioned"`, "null", "null", `"none"`},
		{"Tool@$(toolVersion)", `"Tool"`, `"$(toolVersion)"`, "<unknown:ci_task_version_unparsed>", "<unknown:ci_pin_unknown>"},
	} {
		p := run("steps:\n- task: "+tc.ref+"\n  inputs: {script: echo hi}\n", nil)
		steps := nodesOf(p, model.KindCIStep)
		if len(steps) != 1 {
			t.Fatalf("%s: %d steps, want 1", tc.ref, len(steps))
		}
		s := steps[0]
		got := []string{at(s, "kind"), at(s, "task"), at(s, "task_version"), at(s, "task_major"), at(s, "script")}
		diff(t, tc.ref, got, []string{`"task"`, tc.name, tc.version, tc.major, `"echo hi"`})
		ref := []string{at(s, "external_references", "0", "kind"), at(s, "external_references", "0", "target"), at(s, "external_references", "0", "pin"), at(s, "external_references", "0", "resolved")}
		diff(t, tc.ref+" reference", ref, []string{`"task"`, strconv.Quote(tc.ref), tc.pin, "false"})
	}
}

// container: and resources.containers keep their image reference; an alias
// is replaced by the image it names and an expression stays Unknown.
func TestContainerImages(t *testing.T) {
	t.Parallel()
	const digest = "registry.example.com/acme/build@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		container, image, pin string
	}{
		{"ubuntu:22.04", `"ubuntu:22.04"`, `"exact_version"`},
		{"{image: 'registry.example.com:5000/acme/tools'}", `"registry.example.com:5000/acme/tools"`, `"none"`},
		{"ubuntu:latest", `"ubuntu:latest"`, `"none"`},
		{digest, strconv.Quote(digest), `"digest"`},
		{"acme/build@sha256:abc", `"acme/build@sha256:abc"`, "<unknown:ci_pin_unknown>"},
		{"build", strconv.Quote(digest), `"digest"`},
		{"$[ variables['containerImage'] ]", "<unknown:ci_image_unparsed>", "<unknown:ci_pin_unknown>"},
		{"{options: --user 0}", "<unknown:ci_image_unparsed>", "<missing>"},
	} {
		p := run("resources:\n  containers:\n  - container: build\n    image: "+digest+"\njobs:\n- job: j\n  container: "+tc.container+"\n  steps: []\n", nil)
		jobs := nodesOf(p, model.KindCIJob)
		if len(jobs) != 1 {
			t.Fatalf("%s: %d jobs, want 1", tc.container, len(jobs))
		}
		got := []string{at(jobs[0], "image"), at(jobs[0], "external_references", "0", "pin")}
		diff(t, tc.container, got, []string{tc.image, tc.pin})
		pipeline := first(t, p, model.KindCIPipeline)
		res := []string{at(pipeline, "external_references", "0", "kind"), at(pipeline, "external_references", "0", "target"), at(pipeline, "external_references", "0", "pin")}
		diff(t, tc.container+": resource", res, []string{`"image"`, strconv.Quote(digest), `"digest"`})
	}
	p := run("jobs:\n- job: j\n  steps: []\n", nil)
	if got := at(first(t, p, model.KindCIJob), "image"); got != "null" {
		t.Errorf("job without container: image = %s, want null", got)
	}
}

// What the file does not show stays Unknown on every job, never empty.
func TestJobFactsOutsideTheFileAreUnknown(t *testing.T) {
	t.Parallel()
	p := run("variables:\n- group: acme-shared\n- name: mode\n  value: fast\njobs:\n- job: j\n  variables: {local: 1}\n  steps:\n  - script: x\n    env: {TOKEN: $(System.AccessToken)}\n", nil)
	job := first(t, p, model.KindCIJob)
	got := []string{at(job, "reachable_secrets"), at(job, "token_scope"), at(job, "agent_steps"), at(job, "reachable_variables")}
	diff(t, "job", got, []string{
		"<unknown:ci_secrets_not_in_file>", "<unknown:ci_token_scope_not_in_file>", "<unknown:ci_agent_steps_not_assessed>",
		`{"env":{"local":"1","mode":"fast"},"groups":["acme-shared"],"vars":["local","mode"]}`,
	})
	step := first(t, p, model.KindCIStep)
	diff(t, "step", []string{at(step, "env", "TOKEN"), at(step, "token_scope"), at(step, "index"), at(step, "job")},
		[]string{`"$(System.AccessToken)"`, "<unknown:ci_token_scope_not_in_file>", "0", `"j"`})
}

func templateUnit() *memFiles {
	return &memFiles{files: map[string]string{
		"t/steps.yml":   "steps:\n- script: one\n- template: more.yml\n",
		"t/more.yml":    "steps:\n- script: two\n",
		"t/jobs.yml":    "jobs:\n- job: fromtemplate\n  steps:\n  - template: steps.yml\n",
		"t/stages.yml":  "stages:\n- stage: st\n  jobs:\n  - template: jobs.yml\n",
		"t/vars.yml":    "variables:\n- name: fromtemplate\n  value: 1\n",
		"loop/a.yml":    "steps:\n- script: a\n- template: b.yml\n",
		"loop/b.yml":    "steps:\n- template: /loop/a.yml\n- script: b\n",
		"self.yml":      "steps:\n- template: self.yml\n",
		"d/1.yml":       "steps:\n- script: d1\n- template: 2.yml\n",
		"d/2.yml":       "steps:\n- script: d2\n- template: 3.yml\n",
		"d/3.yml":       "steps:\n- script: d3\n- template: 4.yml\n",
		"d/4.yml":       "steps:\n- script: d4\n- template: 5.yml\n",
		"d/5.yml":       "steps:\n- script: d5\n- template: 6.yml\n",
		"d/6.yml":       "steps:\n- script: d6\n",
		"broken.yml":    "steps: [\n",
		"scalar.yml":    "just text\n",
		"extends.yml":   "jobs:\n- job: governed\n  steps:\n  - script: governed\n",
		"outside.yml":   "steps:\n- script: must-not-appear\n",
		"../escape.yml": "steps:\n- script: must-not-appear\n",
	}}
}

// Local templates are resolved under stages, jobs, steps, variables and
// extends, relative to the including file or to the unit root.
func TestLocalTemplatesAreResolved(t *testing.T) {
	t.Parallel()
	m := templateUnit()
	p := run("variables:\n- template: t/vars.yml\nstages:\n- template: t/stages.yml\n- stage: own\n  jobs:\n  - job: own\n    steps:\n    - template: /t/more.yml@self\n    - ${{ if eq(parameters.extra, true) }}:\n      - script: inserted\n", m)
	diff(t, "scripts", scripts(p), []string{`"one"`, `"two"`, `"two"`, `"inserted"`})
	diff(t, "opened", m.opened, []string{"t/vars.yml", "t/stages.yml", "t/jobs.yml", "t/steps.yml", "t/more.yml"})
	diff(t, "references", references(p), []string{})
	jobs := nodesOf(p, model.KindCIJob)
	if len(jobs) != 2 {
		t.Fatalf("%d jobs, want 2", len(jobs))
	}
	diff(t, "template job", []string{at(jobs[0], "id"), at(jobs[0], "stage"), at(jobs[0], "source_file"), at(jobs[0], "reachable_variables", "vars")},
		[]string{`"fromtemplate"`, `"st"`, `"t/jobs.yml"`, `["fromtemplate"]`})
	first := first(t, p, model.KindCIStep)
	diff(t, "template step", []string{first.File, at(first, "source_file"), at(first, "position", "line"), at(first, "job")},
		[]string{rootPath, `"t/steps.yml"`, "2", `"fromtemplate"`})
	if len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 {
		t.Errorf("diagnostics %v, unparsed %v; want none", p.Diagnostics, p.Unparsed)
	}

	m = templateUnit()
	p = run("extends:\n  template: extends.yml\n", m)
	diff(t, "extends scripts", scripts(p), []string{`"governed"`})
	diff(t, "extends opened", m.opened, []string{"extends.yml"})
	if len(p.Unparsed) != 0 {
		t.Errorf("extends without parameters: unparsed %v, want none", p.Unparsed)
	}

	// Steps passed into a template as a parameter are not modelled, and the
	// pipeline says so; a scalar parameter passes no item.
	for params, incomplete := range map[string]bool{
		"{name: value, flag: true}": false, "{preSteps: [{script: hidden}]}": true, "{pool: {vmImage: x}}": true, "${{ parameters }}": true,
	} {
		for _, root := range []string{"extends:\n  template: extends.yml\n  parameters: ", "steps:\n- template: t/more.yml\n  parameters: "} {
			p = run(root+params+"\n", templateUnit())
			if got := len(p.Unparsed) == 1; got != incomplete || len(nodesOf(p, model.KindCIStep)) != 1 {
				t.Errorf("parameters %s: unparsed %v, %d steps; want incomplete=%v and 1 step", params, p.Unparsed, len(nodesOf(p, model.KindCIStep)), incomplete)
			}
		}
	}
}

// A template outside the unit, behind a cycle, deeper than the limit, of
// another repository, missing or unparsable is recorded as unresolved, and
// no path outside the unit is opened.
func TestUnresolvedTemplatesAndFileAccess(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, steps    string
		scripts, refs  []string
		opened, diags  []string
		incompleteKind bool
	}{
		{
			"outside the unit", "- template: ../escape.yml\n- template: /../outside.yml\n- template: ../../../etc/passwd\n- script: after\n",
			[]string{`"after"`},
			[]string{
				`"../escape.yml" "outside_unit" resolved=false`, `"/../outside.yml" "outside_unit" resolved=false`,
				`"../../../etc/passwd" "outside_unit" resolved=false`,
			},
			nil,
			[]string{},
			true,
		},
		{
			"Windows paths", `- template: ..\escape.yml
- template: templates/..\..\escape.yml
- template: C:/escape.yml
- template: C:escape.yml
- template: \\example.test\share\escape.yml
- template: steps.yml:stream
- template: ..\escape.yml@self
- script: after
`,
			[]string{`"after"`},
			[]string{
				`"..\\escape.yml" "outside_unit" resolved=false`,
				`"templates/..\\..\\escape.yml" "outside_unit" resolved=false`,
				`"C:/escape.yml" "outside_unit" resolved=false`,
				`"C:escape.yml" "outside_unit" resolved=false`,
				`"\\\\example.test\\share\\escape.yml" "outside_unit" resolved=false`,
				`"steps.yml:stream" "outside_unit" resolved=false`,
				`"..\\escape.yml@self" "outside_unit" resolved=false`,
			},
			nil,
			[]string{},
			true,
		},
		{
			"cycle", "- template: loop/a.yml\n- template: self.yml\n- script: after\n",
			[]string{`"a"`, `"b"`, `"after"`},
			[]string{`"/loop/a.yml" "cycle" resolved=false`, `"self.yml" "cycle" resolved=false`},
			[]string{"loop/a.yml", "loop/b.yml", "self.yml"},
			[]string{},
			true,
		},
		{
			"depth", "- template: d/1.yml\n",
			[]string{`"d1"`, `"d2"`, `"d3"`, `"d4"`, `"d5"`},
			[]string{`"6.yml" "depth" resolved=false`},
			[]string{"d/1.yml", "d/2.yml", "d/3.yml", "d/4.yml", "d/5.yml"},
			[]string{},
			true,
		},
		{
			"other repository", "- template: steps.yml@shared\n- template: steps.yml@undeclared\n- script: after\n",
			[]string{`"after"`},
			[]string{`"steps.yml@shared" "remote" resolved=false`, `"steps.yml@undeclared" "remote" resolved=false`},
			nil,
			[]string{},
			true,
		},
		{
			"missing, unparsable and dynamic", "- template: missing.yml\n- template: broken.yml\n- template: scalar.yml\n- template: ${{ parameters.file }}\n- template: [a]\n- script: after\n",
			[]string{`"after"`},
			[]string{
				`"missing.yml" "unreadable" resolved=false`, `"broken.yml" "unparsed" resolved=false`, `"scalar.yml" "unparsed" resolved=false`,
				`"${{ parameters.file }}" "dynamic" resolved=false`, `<unknown:input_unparsed> "dynamic" resolved=false`,
			},
			[]string{"missing.yml", "broken.yml", "scalar.yml"},
			[]string{"parse_error broken.yml", "parse_error scalar.yml"},
			true,
		},
	} {
		m := templateUnit()
		p := run("resources:\n  repositories:\n  - repository: shared\n    type: git\n    name: acme/templates\n    ref: refs/tags/v2\nsteps:\n"+tc.steps, m)
		diff(t, tc.name+": scripts", scripts(p), tc.scripts)
		diff(t, tc.name+": references", references(p), tc.refs)
		diff(t, tc.name+": opened", m.opened, tc.opened)
		diff(t, tc.name+": diagnostics", codes(p), tc.diags)
		if out := outside(m.opened); len(out) != 0 {
			t.Errorf("%s: opened outside the unit: %q", tc.name, out)
		}
		incomplete := slices.ContainsFunc(p.Unparsed, func(u parse.Unparsed) bool {
			return u.Path == rootPath && slices.Contains(u.Kinds, model.KindCIJob) && slices.Contains(u.Kinds, model.KindCIStep)
		})
		if incomplete != tc.incompleteKind {
			t.Errorf("%s: unparsed record of the pipeline = %v, want %v (%v)", tc.name, incomplete, tc.incompleteKind, p.Unparsed)
		}
	}
}

// A template of another repository keeps the ref of its repository
// resource, and the ref decides the pin class.
func TestRemoteTemplateKeepsRef(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ref, wantRef, pin string
	}{
		{"ref: refs/tags/v2", `"refs/tags/v2"`, `"exact_version"`},
		{"ref: refs/heads/main", `"refs/heads/main"`, `"none"`},
		{"ref: 0123456789abcdef0123456789abcdef01234567", `"0123456789abcdef0123456789abcdef01234567"`, `"commit"`},
		{"ref: ${{ parameters.ref }}", `"${{ parameters.ref }}"`, "<unknown:ci_pin_unknown>"},
		{"ref: v2", `"v2"`, "<unknown:ci_pin_unknown>"},
		{"endpoint: acme", "null", `"none"`},
	} {
		p := run("resources:\n  repositories:\n  - repository: shared\n    type: github\n    name: acme/templates\n    "+tc.ref+"\njobs:\n- template: jobs/build.yml@shared\n", nil)
		pipeline := first(t, p, model.KindCIPipeline)
		repo := []string{at(pipeline, "external_references", "0", "kind"), at(pipeline, "external_references", "0", "target"), at(pipeline, "external_references", "0", "ref"), at(pipeline, "external_references", "0", "pin")}
		diff(t, tc.ref+": repository", repo, []string{`"repository"`, `"acme/templates"`, tc.wantRef, tc.pin})
		want := []string{`"template"`, `"jobs/build.yml@shared"`, `"acme/templates"`, `"github"`, tc.wantRef, tc.pin, "false"}
		got := make([]string, len(want))
		for i, s := range []string{"kind", "target", "repository", "type", "ref", "pin", "resolved"} {
			got[i] = at(pipeline, "external_references", "1", s)
		}
		diff(t, tc.ref+": template", got, want)
	}
}

// A file that does not parse gives a diagnostic and an Unparsed record of
// the three kinds, and no node: never a pipeline that looks empty.
func TestUnparsableRootFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, yaml, code string }{
		{"syntax error", "stages:\n- stage: [\n", "parse_error"},
		{"not a mapping", "- a\n- b\n", "parse_error"},
		{"scalar", "text\n", "parse_error"},
		{"empty", "", "parse_error"},
		{"depth", strings.Repeat("[", 200) + strings.Repeat("]", 200), "parse_limit_exceeded"},
	} {
		p := run(tc.yaml, nil)
		if len(p.Nodes) != 0 {
			t.Errorf("%s: %d nodes, want none", tc.name, len(p.Nodes))
		}
		diff(t, tc.name+": diagnostics", codes(p), []string{tc.code + " " + rootPath})
		diff(t, tc.name+": unparsed", p.Unparsed, []parse.Unparsed{{
			Unit: "unit", Path: rootPath, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep},
		}})
	}
	// Jobs and steps of the wrong shape are not silently dropped.
	p := run("jobs: text\n", nil)
	if len(nodesOf(p, model.KindCIPipeline)) != 1 || len(p.Unparsed) != 1 {
		t.Errorf("jobs of the wrong shape: nodes %d, unparsed %v; want the pipeline and one unparsed record", len(p.Nodes), p.Unparsed)
	}
}

// An expired parse budget yields a diagnostic and an Unparsed record, as
// the root file and in the middle of a pipeline: never a shorter pipeline
// that looks complete.
func TestExpiredBudgetFailsClosed(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := parse.UnitInput{ID: "unit", Kind: "repository"}
	f := parse.FileInput{Path: rootPath, Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte("steps:\n- script: x\n")}
	p := ciazure.Model(ctx, u, f, nil)
	diff(t, "diagnostics", codes(p), []string{"parse_timeout " + rootPath})
	if len(p.Nodes) != 0 || len(p.Unparsed) != 1 {
		t.Errorf("%d nodes and unparsed %v; want no node and one record", len(p.Nodes), p.Unparsed)
	}

	// The budget ends while the first template is read.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	f.Data = []byte("steps:\n- template: t.yml\n- script: after\n")
	p = ciazure.Model(ctx, u, f, cancelFiles{cancel})
	diff(t, "diagnostics in a template", codes(p), []string{"parse_timeout t.yml", "parse_timeout " + rootPath})
	diff(t, "scripts", scripts(p), []string{})
	if len(p.Unparsed) != 1 {
		t.Errorf("unparsed %v, want one record", p.Unparsed)
	}
}

// cancelFiles cancels the context when a file is opened.
type cancelFiles struct{ cancel context.CancelFunc }

func (c cancelFiles) Open(string) (io.ReadCloser, error) {
	c.cancel()
	return io.NopCloser(strings.NewReader("steps:\n- script: from-template\n")), nil
}

// aliasBomb is a YAML document whose aliases expand to 9^9 nodes.
func aliasBomb() string {
	var b strings.Builder
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 10; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i-1), 9), ", "))
	}
	b.WriteString("steps: *a9\n")
	return b.String()
}

// A YAML bomb, a 6 MB file and a template fan-out are refused with
// diagnostics, as the root file and as a template, within the memory bound
// of the scan. It is not parallel: it reads the process heap.
func TestBombsAreRefusedWithinLimits(t *testing.T) {
	const maxHeap = 300_000_000 // the resident-size bound of a scan
	big := "steps:\n- script: x\n" + strings.Repeat("# padding\n", 600_000)
	if len(big) < 6_000_000 {
		t.Fatalf("the large fixture has %d bytes, want at least 6 MB", len(big))
	}
	fan := "steps:\n" + strings.Repeat("- template: fan.yml\n", 2_000)
	var (
		ms   runtime.MemStats
		peak uint64
	)
	for _, tc := range []struct {
		name, root string
		files      map[string]string
		diags      []string
		nodes      int
	}{
		{"alias bomb", aliasBomb(), nil, []string{"parse_limit_exceeded " + rootPath}, 0},
		{"6 MB file", big, nil, []string{"file_too_large " + rootPath}, 0},
		{"alias bomb in a template", "steps:\n- template: t.yml\n", map[string]string{"t.yml": aliasBomb()}, []string{"parse_limit_exceeded t.yml"}, 2},
		{"6 MB template", "steps:\n- template: t.yml\n", map[string]string{"t.yml": big}, []string{"file_too_large t.yml"}, 2},
		{
			"template fan-out", fan,
			map[string]string{"fan.yml": "steps:\n" + strings.Repeat("- template: leaf.yml\n", 2_000), "leaf.yml": "steps: []\n"},
			[]string{"model_limit_exceeded " + rootPath},
			2,
		},
		{
			"node fan-out", fan,
			map[string]string{"fan.yml": "steps:\n" + strings.Repeat("- script: x\n", 2_000)},
			[]string{"model_limit_exceeded " + rootPath},
			ciazure.MaxNodes,
		},
	} {
		m := &memFiles{files: tc.files}
		p := run(tc.root, m)
		diff(t, tc.name+": diagnostics", codes(p), tc.diags)
		if len(p.Nodes) != tc.nodes {
			t.Errorf("%s: %d nodes, want %d", tc.name, len(p.Nodes), tc.nodes)
		}
		if len(p.Unparsed) == 0 {
			t.Errorf("%s: no unparsed record: the refusal would read as an empty pipeline", tc.name)
		}
		runtime.ReadMemStats(&ms)
		peak = max(peak, ms.HeapSys)
		if len(m.opened) > len(tc.files) {
			t.Errorf("%s: %d files opened, want each file at most once", tc.name, len(m.opened))
		}
	}
	// The largest heap reservation of the process, sampled after every
	// bomb: a Go heap measurement, as in the parser-bomb set.
	t.Logf("largest HeapSys sample %d bytes (ceiling %d bytes)", peak, maxHeap)
	if peak >= maxHeap {
		t.Errorf("largest HeapSys sample %d bytes, want less than %d", peak, maxHeap)
	}
}

// dirFiles serves a fixture directory and records the paths asked for.
type dirFiles struct {
	dir    string
	opened []string
}

func (d *dirFiles) Open(name string) (io.ReadCloser, error) {
	d.opened = append(d.opened, name)
	if len(outside([]string{name})) != 0 {
		return nil, fs.ErrInvalid
	}
	return os.Open(filepath.Join(d.dir, filepath.FromSlash(name)))
}

// render converts a model value for the golden files: Unknown keeps its
// reason, so that it cannot be confused with null.
func render(v model.Value) any {
	switch v.Kind() {
	case model.KindList:
		out := []any{}
		for _, it := range v.Items() {
			out = append(out, render(it))
		}
		return out
	case model.KindMap:
		out := map[string]any{}
		for _, mb := range v.Members() {
			out[mb.Key] = render(mb.Value)
		}
		return out
	case model.KindUnknown, model.KindNull, model.KindBool, model.KindInt, model.KindString:
	}
	if v.Kind() == model.KindUnknown {
		return v.String()
	}
	var out any
	if err := json.Unmarshal([]byte(v.String()), &out); err != nil {
		return "<invalid>"
	}
	return out
}

// The fixtures of testdata: every construct the parser models, as golden
// JSON of the nodes, the diagnostics, the unparsed records and the files
// opened.
func TestGolden(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	cases := 0
	for _, e := range entries {
		dir := filepath.Join("testdata", e.Name())
		data, err := os.ReadFile(filepath.Join(dir, rootPath))
		if err != nil {
			continue // not a fixture unit (the fuzz corpus)
		}
		cases++
		files := &dirFiles{dir: dir}
		p := run(string(data), files)
		nodes := []any{}
		for _, n := range p.Nodes {
			nodes = append(nodes, map[string]any{
				"kind": n.Kind, "unit": n.Unit, "file": n.File, "client": n.Client, "scope": string(n.Scope),
				"fields": render(model.NewMap(n.Fields, model.Loc{})),
			})
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"nodes": nodes, "diagnostics": p.Diagnostics, "unparsed": p.Unparsed, "opened": files.opened,
		}); err != nil {
			t.Fatal(err)
		}
		got := buf.Bytes()
		golden := filepath.Join(dir, "expected.json")
		if flag.Lookup("update").Value.String() == "true" {
			if err := os.WriteFile(golden, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		if d := cmp.Diff(string(want), string(got)); d != "" {
			t.Errorf("%s: model differs from expected.json (-want +got):\n%s", e.Name(), d)
		}
		if out := outside(files.opened); len(out) != 0 {
			t.Errorf("%s: opened outside the unit: %q", e.Name(), out)
		}
	}
	if cases < 5 {
		t.Errorf("%d fixture units, want at least 5", cases)
	}
}

// badValues reports a broken promise of the reachable_variables of a job or
// of the webhook names of a trigger list, "" for none: every named variable
// has a value entry, every other entry is a conditional one with no known
// value, and a value is text, null or Unknown.
func badValues(n model.Node) string {
	root := model.NewMap(n.Fields, model.Loc{})
	triggers, _ := root.Get("triggers")
	for _, tr := range triggers.Items() {
		hooks, st := tr.Get("webhooks")
		if st == model.StatusAbsent {
			continue
		}
		if name, _ := tr.Get("name"); name.String() != `"ResourceTrigger"` || hooks.Len() == 0 {
			return "webhooks " + hooks.String() + " on trigger " + name.String()
		}
		for _, h := range hooks.Items() {
			if s, ok := h.Str(); !ok || s == "" {
				return "webhook name " + h.String()
			}
		}
	}
	if n.Kind != model.KindCIJob {
		return ""
	}
	reach, _ := root.Get("reachable_variables")
	env, _ := reach.Get("env")
	vars, _ := reach.Get("vars")
	if env.Kind() != model.KindMap || vars.Kind() != model.KindList {
		return "reachable_variables " + reach.String()
	}
	named := map[string]bool{}
	for _, v := range vars.Items() {
		name, _ := v.Str()
		named[name] = true
		if _, st := env.Get(name); st == model.StatusAbsent {
			return fmt.Sprintf("variable %q has no value entry", name)
		}
	}
	for _, m := range env.Members() {
		_, text := m.Value.Str()
		if !text && m.Value.Kind() != model.KindNull && !m.Value.IsUnknown() {
			return fmt.Sprintf("value of %q is %s", m.Key, m.Value.String())
		}
		if !named[m.Key] && (!strings.HasPrefix(m.Key, "${{") || !m.Value.IsUnknown()) {
			return fmt.Sprintf("entry %q is not a named variable", m.Key)
		}
	}
	return ""
}

// FuzzAzureCI: any pipeline file with any template yields nodes or an
// Unparsed record, never a panic; no path outside the unit is opened, the
// node limit holds and the variable values and webhook names keep their shape.
func FuzzAzureCI(f *testing.F) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		if data, err := os.ReadFile(filepath.Join("testdata", e.Name(), rootPath)); err == nil {
			f.Add(data, []byte("steps:\n- script: x\n- template: t.yml\n"))
		}
	}
	f.Add([]byte("steps:\n- template: t.yml\n- template: ../t.yml\n- template: t.yml@other\n"), []byte("steps:\n- template: /azure-pipelines.yml\n"))
	f.Add([]byte("extends: {template: t.yml}\njobs:\n- job: a\n  condition: and(eq(variables['Build.Reason'], 'x'), ne(1, 2))\n"), []byte("jobs: [{job: b, container: {image: a:b}}]\n"))
	f.Add([]byte(aliasBomb()), []byte("steps: [\n"))
	f.Add([]byte("steps:\n- template: ..\\escape.yml\n- template: C:/escape.yml\n- template: steps.yml:stream\n"), []byte("steps: []\n"))
	f.Add([]byte("resources: {webhooks: [{webhook: hook}]}\nvariables:\n- {name: A, value: $(Build.QueuedBy)}\n- ${{ if eq(1, 1) }}: [{name: B, value: x}]\n- template: t.yml\n- text\nsteps:\n- script: x\n"),
		[]byte("variables: {A: [x], B: null, ${{ if eq(1, 1) }}: {C: y}}\n"))
	f.Fuzz(func(t *testing.T, root, tpl []byte) {
		m := &memFiles{files: map[string]string{"t.yml": string(tpl), "a/t.yml": string(root)}}
		p := run(string(root), m)
		if len(nodesOf(p, model.KindCIPipeline)) == 0 && len(p.Unparsed) == 0 {
			t.Fatalf("no pipeline node and no unparsed record; diagnostics %+v", p.Diagnostics)
		}
		if len(p.Nodes) > ciazure.MaxNodes {
			t.Fatalf("%d nodes", len(p.Nodes))
		}
		if out := outside(m.opened); len(out) != 0 {
			t.Fatalf("opened outside the unit: %q", out)
		}
		for _, n := range p.Nodes {
			if n.File != rootPath || n.Unit != "unit" {
				t.Fatalf("node of %q in unit %q", n.File, n.Unit)
			}
			if msg := badValues(n); msg != "" {
				t.Fatalf("%s node: %s", n.Kind, msg)
			}
		}
	})
}

func TestRuleInputTypes(t *testing.T) {
	p := run("pr: {autoCancel: false, branches: {include: [main]}}\nresources: {webhooks: [{webhook: audit}]}\nsteps:\n- checkout: self\n  persistCredentials: $(persist)\n", nil)
	root := p.Nodes[0].Root()
	pr, _ := root.Get("pr_trigger")
	auto, _ := pr.Get("autoCancel")
	if value, ok := auto.Bool(); !ok || value || auto.Loc().Line != 1 {
		t.Fatal(auto)
	}
	hooks, _ := root.Get("webhooks")
	if len(hooks.Items()) != 1 || hooks.Items()[0].Loc().Line != 2 {
		t.Fatal(hooks)
	}
	step := p.Nodes[len(p.Nodes)-1].Root()
	persist, _ := step.Get("persist_credentials")
	if !persist.IsUnknown() || persist.Loc().Line != 5 {
		t.Fatal(persist)
	}
}

// Every service keeps a reference of kind service: an image the file does not
// name has an unknown target, so that it is not read as a job without services.
func TestServiceImages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ services, target, pin string }{
		{"{db: 'acme/db:1'}", `"acme/db:1"`, `"exact_version"`},
		{"{db: {image: acme/db}}", `"acme/db"`, `"none"`},
		{"{db: named}", `"acme/named:2"`, `"exact_version"`},
		{"{db: registry}", "<unknown:ci_image_unparsed>", "<unknown:ci_pin_unknown>"},
		{"{db: }", "<unknown:ci_image_unparsed>", "<unknown:ci_pin_unknown>"},
		{"[db]", "<unknown:ci_image_unparsed>", "<unknown:ci_pin_unknown>"},
		{"'${{ parameters.services }}'", "<unknown:ci_image_unparsed>", "<unknown:ci_pin_unknown>"},
	} {
		p := run("resources:\n  containers:\n  - {container: named, image: 'acme/named:2'}\n  - {container: registry, type: ACR}\njobs:\n- job: j\n  services: "+tc.services+"\n  steps: []\n", nil)
		job := first(t, p, model.KindCIJob)
		got := []string{at(job, "external_references", "0", "kind"), at(job, "external_references", "0", "target"), at(job, "external_references", "0", "pin")}
		diff(t, tc.services, got, []string{`"service"`, tc.target, tc.pin})
	}
}
