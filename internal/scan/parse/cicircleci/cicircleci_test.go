// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cicircleci

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata/golden") //nolint:gochecknoglobals // test flag

const (
	testUnit  = "local/test"
	entryFile = ".circleci/config.yml"
	goldenDir = "testdata/golden"
)

// render converts a model value into JSON types. Unknown is rendered as
// {"$unknown": reason}, so that a golden file tells it from null.
func render(v model.Value) any {
	switch v.Kind() {
	case model.KindUnknown:
		return map[string]any{"$unknown": v.UnknownReason()}
	case model.KindBool:
		b, _ := v.Bool()
		return b
	case model.KindInt:
		i, _ := v.Int()
		return float64(i)
	case model.KindString:
		s, _ := v.Str()
		return s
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
	case model.KindNull:
	}
	return nil
}

func renderNodes(out parse.Produced) []map[string]any {
	nodes := []map[string]any{}
	for _, n := range out.Nodes {
		m, _ := render(n.Root()).(map[string]any)
		nodes = append(nodes, m)
	}
	return nodes
}

// goldenJSON is the golden form of a result: nodes, diagnostics, unparsed.
func goldenJSON(t *testing.T, out parse.Produced) []byte {
	t.Helper()
	diags, unparsed := out.Diagnostics, out.Unparsed
	if diags == nil {
		diags = []parse.Diagnostic{}
	}
	if unparsed == nil {
		unparsed = []parse.Unparsed{}
	}
	b, err := json.MarshalIndent(map[string]any{"nodes": renderNodes(out), "diagnostics": diags, "unparsed": unparsed}, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return append(b, '\n')
}

func parseText(text string) parse.Produced {
	return Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(text)})
}

// noBudget leaves the context of the caller as it is, so that a test sees
// the limit it is about and not the wall-time budget of a slow machine.
func noBudget(ctx context.Context) (context.Context, context.CancelFunc) { return ctx, func() {} }

func parseFixture(t *testing.T, name string) parse.Produced {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(goldenDir, name, "config.yml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return parseText(string(data))
}

func nodesOfKind(nodes []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, n := range nodes {
		if n["kind"] == kind {
			out = append(out, n)
		}
	}
	return out
}

func pipelineNode(t *testing.T, nodes []map[string]any) map[string]any {
	t.Helper()
	ps := nodesOfKind(nodes, model.KindCIPipeline)
	if len(ps) != 1 {
		t.Fatalf("%d ci_pipeline nodes, want 1", len(ps))
	}
	return ps[0]
}

func jobNode(t *testing.T, nodes []map[string]any, id string) map[string]any {
	t.Helper()
	for _, n := range nodesOfKind(nodes, model.KindCIJob) {
		if n["id"] == id {
			return n
		}
	}
	t.Fatalf("no ci_job %q", id)
	return nil
}

func jobIDs(nodes []map[string]any) []string {
	out := []string{}
	for _, n := range nodesOfKind(nodes, model.KindCIJob) {
		out = append(out, fmt.Sprint(n["id"]))
	}
	return out
}

// text renders a field for comparison; an Unknown is "<unknown>".
func text(v any) string {
	if m, ok := v.(map[string]any); ok {
		if _, unknown := m["$unknown"]; unknown {
			return "<unknown>"
		}
	}
	if v == nil {
		return "<null>"
	}
	return fmt.Sprint(v)
}

func jobSteps(nodes []map[string]any, job string) []map[string]any {
	var out []map[string]any
	for _, n := range nodesOfKind(nodes, model.KindCIStep) {
		if n["job"] == job {
			out = append(out, n)
		}
	}
	return out
}

// stepLines returns the steps of a job as "type|uses|run|via", in node order.
func stepLines(nodes []map[string]any, job string) []string {
	out := []string{}
	for _, n := range jobSteps(nodes, job) {
		out = append(out, strings.Join([]string{text(n["type"]), text(n["uses"]), text(n["run"]), text(n["via"])}, "|"))
	}
	return out
}

// refLines returns references as "kind|target|pin|reason"; a reference
// that claims to be resolved is marked, since the parser resolves none.
func refLines(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		line := strings.Join([]string{text(m["kind"]), text(m["target"]), text(m["pin"]), text(m["reason"])}, "|")
		if m["resolved"] != false {
			line += "|RESOLVED"
		}
		out = append(out, line)
	}
	return out
}

// orbLines returns the orbs of a pipeline as "alias|target|pin|version_kind".
func orbLines(p map[string]any) []string {
	out := []string{}
	list, _ := p["orbs"].([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		out = append(out, strings.Join([]string{text(m["alias"]), text(m["target"]), text(m["pin"]), text(m["version_kind"])}, "|"))
	}
	return out
}

// triggerLines returns triggers as "name:trust"; an Unknown list is "<unknown>".
func triggerLines(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return []string{text(v)}
	}
	out := []string{}
	for _, it := range list {
		m, _ := it.(map[string]any)
		out = append(out, text(m["name"])+":"+text(m["trust"]))
	}
	return out
}

func env(job map[string]any) any {
	rv, _ := job["reachable_variables"].(map[string]any)
	return rv["env"]
}

func diff(t *testing.T, what string, got, want any) {
	t.Helper()
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("%s (-want +got):\n%s", what, d)
	}
}

func unparsedWant() []parse.Unparsed {
	return []parse.Unparsed{{Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}}}
}

// Criterion 1: every fixture produces the nodes of its golden file.
func TestGolden(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(goldenDir)
	if err != nil {
		t.Fatalf("read %s: %v", goldenDir, err)
	}
	kinds := map[string]bool{}
	cases := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		cases++
		out := parseFixture(t, e.Name())
		for _, n := range out.Nodes {
			kinds[n.Kind] = true
		}
		got := goldenJSON(t, out)
		file := filepath.Join(goldenDir, e.Name(), "golden.json")
		if *update {
			if err := os.WriteFile(file, got, 0o600); err != nil {
				t.Fatalf("write golden: %v", err)
			}
			continue
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("%s: no golden file: %v", e.Name(), err)
			continue
		}
		diff(t, e.Name(), string(got), string(want))
	}
	if cases < 6 {
		t.Errorf("%d golden cases, want at least 6", cases)
	}
	for _, k := range []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep} {
		if !kinds[k] {
			t.Errorf("no fixture produced a %s node", k)
		}
	}
}

// Jobs, executors, images with their pins, environment, steps and the
// contexts a workflow gives a job.
func TestBasicPipeline(t *testing.T) {
	t.Parallel()
	out := parseFixture(t, "basic")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	p := pipelineNode(t, nodes)
	diff(t, "pipeline common fields", []any{p["platform"], p["client"], p["file"], p["scope"], p["unit"]},
		[]any{Client, Client, entryFile, "project", testUnit})
	diff(t, "pipeline version, setup, complete", []any{p["version"], p["setup"], p["model_complete"]}, []any{"2.1", false, true})
	diff(t, "pipeline workflows", p["workflows"], []any{"main"})
	diff(t, "jobs", jobIDs(nodes), []string{"build", "machine-job", "mac-job", "moving"})

	build := jobNode(t, nodes, "build")
	const digestImage = "registry.example.com/acme/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	diff(t, "build facts", []any{build["workflow"], build["job"], build["job_type"], build["executor_type"], build["resource_class"], build["model_complete"]},
		[]any{"main", "build", "job", "docker", "medium", true})
	diff(t, "build image", build["image"], digestImage)
	diff(t, "build references", refLines(build["external_references"]), []string{
		"image|" + digestImage + "|digest|external", "service|cimg/postgres:16.2|exact_version|external", "service|redis|none|external",
	})
	diff(t, "build contexts", build["contexts"], []any{"acme-deploy", "acme-registry"})
	diff(t, "build env", env(build), map[string]any{"MODE": "release", "LOG_LEVEL": "debug"})
	diff(t, "build secrets (project variables reach every job)", build["reachable_secrets"], []any{"*"})
	diff(t, "build position (the workflow entry)", build["position"], map[string]any{"line": float64(45), "column": float64(9)})
	diff(t, "build steps", stepLines(nodes, "build"), []string{
		"builtin|checkout|<null>|<null>", "run|<null>|make build|<null>", "run|<null>|make test\nmake lint\n|<null>", "builtin|store_artifacts|<null>|<null>",
	})
	steps := jobSteps(nodes, "build")
	diff(t, "step name, env, index", []any{steps[2]["name"], steps[2]["env"], steps[2]["index"], steps[2]["workflow"]},
		[]any{"Test", map[string]any{"GOFLAGS": "-race"}, float64(2), "main"})

	machine := jobNode(t, nodes, "machine-job")
	diff(t, "machine facts", []any{machine["executor_type"], machine["image"], machine["contexts"], machine["requires"]},
		[]any{"machine", "ubuntu-2204:2024.01.1", []any{"acme-deploy"}, []any{"build"}})
	diff(t, "machine references", refLines(machine["external_references"]), []string{"image|ubuntu-2204:2024.01.1|exact_version|external"})
	diff(t, "a template stays as written", stepLines(nodes, "machine-job"), []string{"run|<null>|echo << pipeline.git.branch >>|<null>"})

	mac := jobNode(t, nodes, "mac-job")
	diff(t, "macos facts", []any{mac["executor_type"], mac["image"], mac["contexts"]}, []any{"macos", nil, []any{}})
	diff(t, "moving machine tag is no pin", refLines(jobNode(t, nodes, "moving")["external_references"]), []string{"image|ubuntu-2204:current|none|external"})

	// The pre-steps and post-steps of a workflow entry run around the steps
	// of its job, also when an orb defines the job.
	around := renderNodes(parseText("version: 2.1\norbs: {node: circleci/node@5.2.0}\njobs:\n  build:\n    machine: true\n    steps: [checkout]\n" +
		"workflows:\n  w:\n    jobs:\n      - build:\n          pre-steps: [{run: echo before}]\n          post-steps: [{run: echo after}]\n" +
		"      - node/test:\n          pre-steps: [{run: echo first}]\n"))
	diff(t, "pre-steps and post-steps", stepLines(around, "build"), []string{
		"run|<null>|echo before|<null>", "builtin|checkout|<null>|<null>", "run|<null>|echo after|<null>",
	})
	diff(t, "pre-steps of an orb job", stepLines(around, "node/test"), []string{"run|<null>|echo first|<null>"})

	for _, j := range nodesOfKind(nodes, model.KindCIJob) {
		for _, field := range []string{"token_scope", "agent_steps"} {
			if text(j[field]) != "<unknown>" {
				t.Errorf("job %v: %s = %v, want Unknown", j["id"], field, j[field])
			}
		}
		diff(t, fmt.Sprintf("job %v triggers", j["id"]), triggerLines(j["triggers"]), []string{"push:<unknown>"})
	}
}

// Orbs keep their version; @volatile, a missing version and the other
// forms that are no pin are marked; orb jobs, commands and executors are
// unresolved references.
func TestOrbs(t *testing.T) {
	t.Parallel()
	out := parseFixture(t, "orbs")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	p := pipelineNode(t, nodes)
	diff(t, "orbs", orbLines(p), []string{
		"node|circleci/node@5.2.0|exact_version|exact",
		"slack|circleci/slack@4|range|range",
		"aws|circleci/aws-cli@4.1|range|range",
		"tools|acme/tools@volatile|none|volatile",
		"nover|acme/unpinned|none|missing",
		"preview|acme/preview@dev:first|none|dev",
		"remote|https://orbs.example.com/acme/shared.yml|none|url",
		"param|acme/param@<< pipeline.parameters.orb_version >>|<unknown>|template",
		"local|local|<unknown>|inline",
	})
	diff(t, "orb references", refLines(p["orbs"])[0], "orb|circleci/node@5.2.0|exact_version|external")
	diff(t, "inline orb", refLines(p["orbs"])[8], "orb|local|<unknown>|inline_not_expanded")
	diff(t, "pipeline external references are the orbs that are not in the file", len(refLines(p["external_references"])), 8)
	diff(t, "pipeline complete", p["model_complete"], false)
	diff(t, "jobs", jobIDs(nodes), []string{"test", "lint", "node/test", "local/inline-job", "deploy-prod"})

	test := jobNode(t, nodes, "test")
	diff(t, "test executor", []any{test["executor"], test["executor_type"], text(test["image"]), test["model_complete"]},
		[]any{"node/default", "orb", "<unknown>", false})
	diff(t, "test references", refLines(test["external_references"]), []string{
		"orb_executor|node/default|exact_version|external",
		"orb_command|node/install-packages|exact_version|external",
		"orb_command|slack/notify|range|external",
		"orb_command|local/greet|<unknown>|inline_not_expanded",
	})
	diff(t, "test steps", stepLines(nodes, "test"), []string{
		"builtin|checkout|<null>|<null>", "orb_command|node/install-packages|<null>|<null>", "run|<null>|npm test|<null>",
		"orb_command|slack/notify|<null>|<null>", "orb_command|local/greet|<null>|<null>",
	})
	diff(t, "step reference", refLines(jobSteps(nodes, "test")[1]["external_references"]), []string{"orb_command|node/install-packages|exact_version|external"})
	diff(t, "executor given as a mapping", refLines(jobNode(t, nodes, "lint")["external_references"]), []string{
		"orb_executor|node/default|exact_version|external", "orb_command|tools/lint|none|external",
	})

	orbJob := jobNode(t, nodes, "node/test")
	diff(t, "orb job", []any{orbJob["job"], orbJob["job_type"], orbJob["contexts"], orbJob["model_complete"], text(orbJob["image"])},
		[]any{"node/test", "orb", []any{"acme-npm"}, false, "<unknown>"})
	diff(t, "orb job reference", refLines(orbJob["external_references"]), []string{"orb_job|node/test|exact_version|external"})
	diff(t, "orb job has no steps", len(jobSteps(nodes, "node/test")), 0)
	diff(t, "inline orb job", refLines(jobNode(t, nodes, "local/inline-job")["external_references"]), []string{"orb_job|local/inline-job|<unknown>|inline_not_expanded"})
	renamed := jobNode(t, nodes, "deploy-prod")
	diff(t, "renamed orb job of an orb without a version", []any{renamed["job"], refLines(renamed["external_references"])},
		[]any{"nover/deploy", []string{"orb_job|nover/deploy|none|external"}})
}

// Inline commands and executors are expanded, through anchors, aliases,
// merge keys and conditional steps; a job used twice is two job nodes.
func TestReuse(t *testing.T) {
	t.Parallel()
	out := parseFixture(t, "reuse")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	diff(t, "pipeline complete", pipelineNode(t, nodes)["model_complete"], true)
	diff(t, "jobs", jobIDs(nodes), []string{"unit", "integration", "integration-nightly"})

	unit := jobNode(t, nodes, "unit")
	diff(t, "unit executor", []any{unit["executor"], unit["executor_type"], unit["image"], unit["resource_class"], unit["model_complete"]},
		[]any{"go", "docker", "cimg/go:1.22.4", "large", true})
	diff(t, "unit env (the job wins over the executor)", env(unit), map[string]any{"CGO_ENABLED": "0", "SHARED": "1"})
	diff(t, "unit steps", stepLines(nodes, "unit"), []string{
		"builtin|checkout|<null>|setup", "builtin|restore_cache|<null>|setup", "run|<null>|go mod download|setup>prepare",
		"run|<null>|go test ./...|<null>", "run|<null>|go env|report", "run|<null>|echo done|report",
	})
	var conditional []any
	for _, s := range jobSteps(nodes, "unit") {
		conditional = append(conditional, s["conditional"])
	}
	diff(t, "steps below when and unless are conditional", conditional, []any{false, false, false, false, true, true})

	integration := jobNode(t, nodes, "integration")
	diff(t, "integration env", env(integration), map[string]any{"CGO_ENABLED": "0", "SHARED": "job", "EXTRA": "yes"})
	diff(t, "integration requires", integration["requires"], []any{"unit"})
	diff(t, "integration steps", stepLines(nodes, "integration"), []string{
		"builtin|checkout|<null>|setup", "builtin|restore_cache|<null>|setup", "run|<null>|go mod download|setup>prepare",
		"run|<null>|go mod download|<null>", "run|<null>|go test -tags integration ./...|<null>",
	})
	nightly := jobNode(t, nodes, "integration-nightly")
	diff(t, "second use of the job", []any{nightly["workflow"], nightly["job"], nightly["contexts"], len(jobSteps(nodes, "integration-nightly"))},
		[]any{"nightly", "integration", []any{"acme-nightly"}, 5})
}

// Filters and conditions set the trigger class. A branch pipeline is
// trusted or fork only on evidence in the file; whether a fork pull request
// starts one is a project setting, so the class is Unknown otherwise.
func TestTriggerClass(t *testing.T) {
	t.Parallel()
	out := parseFixture(t, "triggers")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	for id, want := range map[string][]string{
		"build":            {"push:<unknown>"},
		"hold":             {"push:<unknown>"},
		"deploy":           {"push:trusted"},
		"preview":          {"push:fork"},
		"release":          {"tag:trusted"},
		"audit-no-forks":   {"push:trusted"},
		"audit-any-regex":  {"push:<unknown>"},
		"audit-template":   {"push:<unknown>"},
		"audit-tags-too":   {"push:<unknown>", "tag:trusted"},
		"audit-nightly":    {"schedule:trusted"},
		"deploy-on-demand": {"push:<unknown>"},
		"audit-forks":      {"push:fork"},
		"unused":           {},
	} {
		diff(t, id+" triggers", triggerLines(jobNode(t, nodes, id)["triggers"]), want)
	}
	diff(t, "pipeline triggers", triggerLines(pipelineNode(t, nodes)["triggers"]), []string{
		"push:<unknown>", "push:trusted", "push:fork", "tag:trusted", "schedule:trusted",
	})
	diff(t, "steps carry the triggers of their job", triggerLines(jobSteps(nodes, "preview")[0]["triggers"]), []string{"push:fork"})

	hold := jobNode(t, nodes, "hold")
	diff(t, "approval job", []any{hold["job_type"], hold["requires"], len(jobSteps(nodes, "hold")), hold["model_complete"]},
		[]any{"approval", []any{"build"}, 0, true})
	deploy := jobNode(t, nodes, "deploy")
	diff(t, "filters are kept", deploy["filters"], map[string]any{"branches": map[string]any{"only": "main"}})
	diff(t, "conditional workflows", []any{deploy["conditional"], jobNode(t, nodes, "deploy-on-demand")["conditional"], jobNode(t, nodes, "audit-forks")["conditional"]},
		[]any{false, true, true})
	unused := jobNode(t, nodes, "unused")
	diff(t, "a job no workflow names", []any{unused["workflow"], len(jobSteps(nodes, "unused"))}, []any{nil, 1})

	// Without workflows the job named build runs for every push.
	nodes = renderNodes(parseFixture(t, "no-workflows"))
	diff(t, "version 2 jobs", jobIDs(nodes), []string{"build", "helper"})
	diff(t, "build", triggerLines(jobNode(t, nodes, "build")["triggers"]), []string{"push:<unknown>"})
	diff(t, "helper", triggerLines(jobNode(t, nodes, "helper")["triggers"]), []string{})
	diff(t, "latest is no pin", refLines(jobNode(t, nodes, "build")["external_references"]), []string{"image|cimg/base:latest|none|external"})
	diff(t, "machine: true", []any{jobNode(t, nodes, "helper")["executor_type"], jobNode(t, nodes, "helper")["image"]}, []any{"machine", nil})
}

// A branch filter makes the push trigger trusted only when no pull/<number>
// branch can run the job: every such name is ignored, or none matches only.
// One sample name that a filter happens to miss or catch is no proof.
func TestBranchFilterNeedsProof(t *testing.T) {
	t.Parallel()
	for filter, want := range map[string]string{
		`{ignore: '/pull\/1.*/'}`:                              "push:<unknown>", // pull/2 still runs
		`{ignore: pull/123}`:                                   "push:<unknown>",
		`{ignore: '/pull\/[0-9]{1,3}/'}`:                       "push:<unknown>", // pull/1000 still runs
		`{only: '/pul+\/\d/'}`:                                 "push:<unknown>", // matches pull/7
		`{ignore: '/pull\/[0-9]+/'}`:                           "push:trusted",
		`{ignore: '/pull\/.*/'}`:                               "push:trusted",
		`{ignore: ['/pull\/[1-4][0-9]*/', '/pull\/[5-9].*/']}`: "push:trusted",
		`{ignore: '/(?i)PULL\/\d+/'}`:                          "push:trusted",
		`{ignore: '/pull\/\d+\b/'}`:                            "push:trusted",
		`{only: '/pull.[4-9][0-9]*/'}`:                         "push:<unknown>", // matches pull/42
		`{only: '/[a-z]+\/[0-9]{4,}/'}`:                        "push:<unknown>", // matches pull/1234
		`{only: '/(?i)PULL.[0-9]+/'}`:                          "push:<unknown>",
		`{only: '/.*/'}`:                                       "push:<unknown>",
		`{only: main}`:                                         "push:trusted",
		`{only: [main, '/release\/.*/']}`:                      "push:trusted",
		`{only: '/(/'}`:                                        "push:<unknown>",
		`{only: '/main|feat.*/', ignore: '/x/'}`:               "push:trusted",
		`{ignore: ['/x)|(?:.*/', main]}`:                       "push:<unknown>", // one pattern cannot widen another
		`{ignore: '/pull\/[0-9]+|a{1000}|b{1000}|c{1000}|d{1000}|e{1000}/'}`: "push:<unknown>", // over the budget
		`{only: '/pull\/[0-9]+/'}`: "push:fork",
	} {
		text := "version: 2.1\njobs:\n  j:\n    docker: [{image: cimg/base:2024.06}]\n    steps: [checkout]\n" +
			"workflows:\n  w:\n    jobs:\n      - j:\n          filters:\n            branches: " + filter + "\n"
		out := parseText(text)
		diff(t, filter+" diagnostics", len(out.Diagnostics), 0)
		diff(t, filter, triggerLines(jobNode(t, renderNodes(out), "j")["triggers"]), []string{want})
	}
}

// Criterion 2, first half: what the file does not hold is recorded as
// unresolved: a command cycle, a name that is not defined, an orb, and a
// continuation configuration inside or outside the unit.
func TestUnresolved(t *testing.T) {
	t.Parallel()
	out := parseFixture(t, "unresolved")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	p := pipelineNode(t, nodes)
	diff(t, "setup pipeline is never complete", []any{p["setup"], p["model_complete"]}, []any{true, false})
	diff(t, "pipeline references", refLines(p["external_references"]), []string{
		"orb|circleci/continuation@1.0.0|exact_version|external",
		"orb|circleci/path-filtering@1|range|external",
		"continuation|/tmp/generated.yml|<unknown>|outside_unit",
		"continuation|../outside/continue.yml|<unknown>|outside_unit",
		"continuation|.circleci/continue_config.yml|<unknown>|not_read",
		"continuation|.circleci/../../escape.yml|<unknown>|outside_unit",
		"continuation|.circleci/<< pipeline.parameters.next >>.yml|<unknown>|template",
	})
	diff(t, "jobs", jobIDs(nodes), []string{"generate", "loose", "ghost-job", "path-filtering/filter", "continuation/continue"})

	generate := jobNode(t, nodes, "generate")
	diff(t, "generate steps", stepLines(nodes, "generate"), []string{
		"builtin|checkout|<null>|<null>",
		"run|<null>|echo ping|ping",
		"run|<null>|echo pong|ping>pong",
		"command|ping|<null>|ping>pong",
		"command|self|<null>|self",
		"command|no-such-command|<null>|<null>",
		"run|<null>|./generate.sh > /tmp/generated.yml|<null>",
		"orb_command|continuation/continue|<null>|<null>",
	})
	diff(t, "generate references", refLines(generate["external_references"]), []string{
		"executor|missing-executor|<unknown>|not_found",
		"command|ping|<unknown>|cycle",
		"command|self|<unknown>|cycle",
		"command|no-such-command|<unknown>|not_found",
		"orb_command|continuation/continue|exact_version|external",
		"continuation|/tmp/generated.yml|<unknown>|outside_unit",
	})
	diff(t, "generate facts", []any{generate["executor"], generate["executor_type"], text(generate["image"]), generate["model_complete"]},
		[]any{"missing-executor", "unknown", "<unknown>", false})
	ghost := jobNode(t, nodes, "ghost-job")
	diff(t, "a job that is not defined", []any{ghost["job_type"], ghost["model_complete"], refLines(ghost["external_references"])},
		[]any{"missing", false, []string{"job|ghost-job|<unknown>|not_found"}})
	diff(t, "orb job with a configuration path", refLines(jobNode(t, nodes, "path-filtering/filter")["external_references"]), []string{
		"orb_job|path-filtering/filter|range|external", "continuation|.circleci/../../escape.yml|<unknown>|outside_unit",
	})
}

// recorder is the file-access recorder of the tests: every path the parser
// asks the unit for is recorded, and answered with a configuration whose job
// would be visible in the model.
type recorder struct{ opened []string }

const leaked = "version: 2.1\njobs:\n  leaked-job:\n    docker: [{image: cimg/base:2024.06}]\n    steps: [{run: echo LEAKED}]\n"

func (r *recorder) ReadFile(_ context.Context, p string, _ int64) ([]byte, error) {
	r.opened = append(r.opened, p)
	return []byte(leaked), nil
}

// Criterion 2, second half: nothing outside the unit is opened. The parser
// is handed the reader of the unit and the recorder shows it asks for no file:
// not the continuation configurations inside or outside the unit, not an orb.
// Its sources reach no other file, socket or process: they import nothing
// that opens one and use only the in-memory parts of the parse package.
func TestNothingOutsideTheUnitIsOpened(t *testing.T) {
	t.Parallel()
	fixtures, err := filepath.Glob(filepath.Join(goldenDir, "*", "config.yml"))
	if err != nil || len(fixtures) < 6 {
		t.Fatalf("fixtures: %v (%d)", err, len(fixtures))
	}
	for _, f := range fixtures {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rec := &recorder{}
		out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
		diff(t, f+" files opened", rec.opened, []string(nil))
		if strings.Contains(string(goldenJSON(t, out)), "LEAKED") {
			t.Errorf("%s: content of another file reached the model", f)
		}
	}

	allowedImports := []string{
		"context", "path", "regexp", "regexp/syntax", "slices", "strconv", "strings",
		"github.com/secruna/secruna/internal/scan/model", "github.com/secruna/secruna/internal/scan/parse",
	}
	// The parse package also holds the file readers of other parsers; only
	// the YAML builder and the result types may be used here.
	allowedParse := []string{
		"Code", "CodeModelLimitExceeded", "CodeParseError", "CodeParseTimeout", "CodeValueTruncated", "Diagnostic",
		"Input", "Location", "MaxFileBytes", "MaxStringBytes", "NewDiagnostic", "Produced", "Unparsed", "WithParseBudget", "YAML",
		"YAMLBool", "YAMLMap", "YAMLMember", "YAMLNull", "YAMLPos", "YAMLSeq", "YAMLString", "YAMLValue",
	}
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, file := range sources {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		checked++
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); !slices.Contains(allowedImports, p) || imp.Name != nil {
				t.Errorf("%s imports %s: the parser must not be able to open a file or a connection", file, p)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "parse" && !slices.Contains(allowedParse, sel.Sel.Name) {
					t.Errorf("%s uses parse.%s, which is not one of the in-memory parts", file, sel.Sel.Name)
				}
			}
			return true
		})
	}
	if checked < 3 {
		t.Fatalf("%d source files checked", checked)
	}
}

func aliasBomb() string {
	var b strings.Builder
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i <= 9; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [*a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d]\n", i, i, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1)
	}
	b.WriteString("jobs:\n  build:\n    steps: *a9\n")
	return b.String()
}

// commandBomb is depth inline commands, each calling the one before it fan
// times, so that the expanded job has fan^depth steps.
func commandBomb(depth, fan int) string {
	var b strings.Builder
	b.WriteString("version: 2.1\ncommands:\n  c0:\n    steps:\n      - run: echo value\n")
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&b, "  c%d:\n    steps:\n", i)
		for range fan {
			fmt.Fprintf(&b, "      - c%d\n", i-1)
		}
	}
	fmt.Fprintf(&b, "jobs:\n  build:\n    machine: true\n    steps:\n      - c%d\nworkflows:\n  w:\n    jobs: [build]\n", depth)
	return b.String()
}

// workflowBomb is one job of many steps that many workflow entries use.
func workflowBomb(steps, uses int) string {
	var b strings.Builder
	b.WriteString("version: 2.1\njobs:\n  build:\n    machine: true\n    steps:\n")
	for range steps {
		b.WriteString("      - run: echo value\n")
	}
	b.WriteString("workflows:\n  w:\n    jobs:\n")
	for i := range uses {
		fmt.Fprintf(&b, "      - build:\n          name: build-%d\n", i)
	}
	return b.String()
}

// textBomb is one long text that steps repeat through an alias: each
// copy would be converted and checked for credentials again.
func textBomb(size, copies int) string {
	var b strings.Builder
	b.WriteString("version: 2.1\nlong: &long \"" + strings.Repeat("echo word ", size/10) + "\"\njobs:\n  build:\n    machine: true\n    steps:\n")
	for range copies {
		b.WriteString("      - run: *long\n")
	}
	return b.String()
}

// nameBomb is an inline command with a long name and many steps: every
// step would repeat the name in its via field.
func nameBomb(size, steps int) string {
	name := strings.Repeat("n", size)
	var b strings.Builder
	b.WriteString("version: 2.1\ncommands:\n  " + name + ":\n    steps:\n")
	for range steps {
		b.WriteString("      - run: echo word\n")
	}
	b.WriteString("jobs:\n  build:\n    machine: true\n    steps:\n      - " + name + "\n")
	return b.String()
}

// countdown is a context that expires after a number of Err calls, so that
// a deadline in the middle of a parse needs no clock.
type countdown struct {
	context.Context //nolint:containedctx // test double of a deadline

	left *int
}

func (c countdown) Err() error {
	if *c.left--; *c.left < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// Criterion 3: a YAML bomb and a 6 MB file are refused with one diagnostic
// and without nodes, inside the memory bound of the scan (NFR-0.16: 300 MB
// resident; the test bounds everything allocated during one parse, which
// bounds what the parse can add to the resident set). Each bomb is refused
// by its own limit, checked without the wall-time budget so that the result
// does not depend on the speed of the machine; with the budget that Parse
// applies itself, each is refused by its limit or by parse_timeout, so that
// no bomb holds the scan longer than the 1 s budget of one file.
func TestBombs(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
	const maxAlloc = 256 << 20
	for _, tc := range []struct {
		name, data string
		code       parse.Code
		limit      parse.Limit
	}{
		{name: "six megabytes", data: strings.Repeat("key: value\n", (6<<20)/11+1), code: parse.CodeFileTooLarge},
		{name: "alias bomb", data: aliasBomb(), code: parse.CodeParseLimitExceeded, limit: parse.LimitYAMLAliases},
		{name: "nesting", data: "jobs: " + strings.Repeat("[", 200) + strings.Repeat("]", 200) + "\n", code: parse.CodeParseLimitExceeded, limit: parse.LimitDepth},
		{name: "command fan-out", data: commandBomb(12, 10), code: parse.CodeModelLimitExceeded},
		{name: "workflow fan-out", data: workflowBomb(400, 400), code: parse.CodeModelLimitExceeded},
		{name: "aliased long text", data: textBomb(512<<10, 24), code: parse.CodeModelLimitExceeded},
		{name: "long command name", data: nameBomb(1000, 6000), code: parse.CodeModelLimitExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
			in := Input{Unit: testUnit, Path: entryFile, Data: []byte(tc.data)}
			if out := Parse(context.Background(), in); len(out.Nodes) != 0 || len(out.Diagnostics) != 1 ||
				(out.Diagnostics[0].Code != tc.code && out.Diagnostics[0].Code != parse.CodeParseTimeout) {
				t.Errorf("within the budget: %d nodes, diagnostics %+v; want one %s or parse_timeout and no node", len(out.Nodes), out.Diagnostics, tc.code)
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			out := parseWithin(context.Background(), in, noBudget)
			runtime.ReadMemStats(&after)
			got := after.TotalAlloc - before.TotalAlloc
			t.Logf("allocated %d KiB during the parse", got>>10)
			if got > maxAlloc {
				t.Errorf("allocated %d bytes, more than %d", got, maxAlloc)
			}
			if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || out.Diagnostics[0].Limit != tc.limit {
				t.Fatalf("diagnostics = %+v, want one %s (limit %q)", out.Diagnostics, tc.code, tc.limit)
			}
			d := out.Diagnostics[0]
			if d.Class != parse.ClassError && tc.code != parse.CodeFileTooLarge {
				t.Errorf("class = %s, want error", d.Class)
			}
			if strings.Contains(d.Message, "value") {
				t.Errorf("diagnostic echoes the input: %q", d.Message)
			}
			diff(t, "path", d.Path, entryFile)
			diff(t, "nodes", len(out.Nodes), 0)
			diff(t, "unparsed", out.Unparsed, unparsedWant())
		})
	}
}

// A file that fails to parse gives a diagnostic, no node and the record that
// its kinds are not assessed; the diagnostic never quotes the input.
func TestParseFailureFailsClosed(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	const job = "jobs:\n  build:\n    machine: true\n    steps: [checkout]\n"
	for _, tc := range []struct {
		name, data string
		ctx        context.Context //nolint:containedctx // table of contexts under test
		code       parse.Code
	}{
		{name: "syntax", data: "jobs:\n  build:\n    steps: [run: SENSITIVE_MARKER\nother: x\n", code: parse.CodeParseError},
		{name: "list at the top", data: "- SENSITIVE_MARKER\n- b\n", code: parse.CodeParseError},
		{name: "scalar at the top", data: "SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "jobs is a list", data: "jobs: [SENSITIVE_MARKER]\n", code: parse.CodeParseError},
		{name: "job is a scalar", data: "jobs:\n  build: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "workflows is a list", data: job + "workflows: [SENSITIVE_MARKER]\n", code: parse.CodeParseError},
		{name: "workflow is a scalar", data: job + "workflows:\n  w: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "workflow job is a number", data: job + "workflows:\n  w:\n    jobs: [7]\n", code: parse.CodeParseError},
		{name: "commands is a scalar", data: job + "commands: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "cancelled", data: job, ctx: cancelled, code: parse.CodeParseTimeout},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		out := Parse(ctx, Input{Unit: testUnit, Path: entryFile, Data: []byte(tc.data)})
		diff(t, tc.name+": nodes", len(out.Nodes), 0)
		diff(t, tc.name+": unparsed", out.Unparsed, unparsedWant())
		if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || out.Diagnostics[0].Class != parse.ClassError {
			t.Errorf("%s: diagnostics = %+v, want one %s of class error", tc.name, out.Diagnostics, tc.code)
			continue
		}
		d := out.Diagnostics[0]
		if d.Unit != testUnit || d.Path != entryFile || strings.Contains(d.Message, "SENSITIVE_MARKER") {
			t.Errorf("%s: diagnostic %+v: wrong location or the input is quoted", tc.name, d)
		}
	}

	// The configured size limit is applied.
	out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(job), MaxFileBytes: 8})
	if len(out.Nodes) != 0 || len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeFileTooLarge {
		t.Errorf("configured limit: %d nodes, diagnostics %+v; want file_too_large and no node", len(out.Nodes), out.Diagnostics)
	}

	// A deadline that passes while the steps are expanded ends the parse:
	// the same file parses with a budget of calls that is never used up.
	for left, code := range map[int]parse.Code{20: parse.CodeParseTimeout, 1 << 30: ""} {
		out = parseWithin(countdown{Context: context.Background(), left: &left}, Input{Unit: testUnit, Path: entryFile, Data: []byte(workflowBomb(50, 2))}, noBudget)
		if code == "" {
			diff(t, "no deadline: nodes, diagnostics", []int{len(out.Nodes), len(out.Diagnostics)}, []int{103, 0})
		} else if len(out.Nodes) != 0 || len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != code || len(out.Unparsed) != 1 {
			t.Errorf("deadline during the expansion: %d nodes, diagnostics %+v; want one %s and no node", len(out.Nodes), out.Diagnostics, code)
		}
	}

	// A single value above the limit of one value is Unknown, with one
	// warning for the file, however often an alias repeats it. The wall-time
	// budget is left out: the deadline case above covers it.
	out = parseWithin(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(textBomb(parse.MaxStringBytes+10, 3))}, noBudget)
	if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeValueTruncated || strings.Contains(out.Diagnostics[0].Message, "word") {
		t.Errorf("value above the limit: diagnostics %+v; want one value_truncated that does not quote it", out.Diagnostics)
	}
	diff(t, "value above the limit: steps", stepLines(renderNodes(out), "build"), slices.Repeat([]string{"run|<null>|<unknown>|<null>"}, 3))

	// An empty file is a pipeline without jobs, not a failure.
	out = parseText("")
	diff(t, "empty file: nodes, diagnostics, unparsed", []int{len(out.Nodes), len(out.Diagnostics), len(out.Unparsed)}, []int{1, 0, 0})
	diff(t, "empty file: kind", out.Nodes[0].Kind, model.KindCIPipeline)

	// Steps of a shape the parser does not know are Unknown, never dropped,
	// and the job is not complete.
	nodes := renderNodes(parseText(job + "  odd:\n    machine: true\n    steps:\n      - 7\n      - {run: a, checkout: {}}\n      - run: [x]\n  templated:\n    machine: true\n    steps: << parameters.steps >>\n"))
	diff(t, "odd steps", stepLines(nodes, "odd"), []string{"unknown|<null>|<unknown>|<null>", "unknown|<null>|<unknown>|<null>", "run|<null>|<unknown>|<null>"})
	diff(t, "odd job complete", jobNode(t, nodes, "odd")["model_complete"], false)
	diff(t, "templated steps", stepLines(nodes, "templated"), []string{"unknown|<null>|<unknown>|<null>"})
	diff(t, "templated job complete", jobNode(t, nodes, "templated")["model_complete"], false)
}

// Parse applies the wall-time budget of one file itself (scan-engine §3.2,
// parse.WithParseBudget), whatever context the caller passes. The budget is
// observed through its constructor, without reading the clock.
func TestParseAppliesItsOwnTimeBudget(t *testing.T) {
	t.Parallel()
	const job = "jobs:\n  build:\n    machine: true\n    steps: [checkout]\n"
	calls := 0
	expired := func(ctx context.Context) (context.Context, context.CancelFunc) {
		calls++
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx, cancel
	}
	out := parseWithin(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(job)}, expired)
	diff(t, "budgets applied", calls, 1)
	diff(t, "nodes", len(out.Nodes), 0)
	diff(t, "unparsed", out.Unparsed, unparsedWant())
	if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeParseTimeout {
		t.Errorf("diagnostics = %+v, want one parse_timeout", out.Diagnostics)
	}
}

// A job whose images, machine or conditional steps come from a template or
// another shape the parser does not read is not complete, and neither is
// its pipeline: a rule never takes such a job for a fully modelled one.
func TestTemplatedShapesAreIncomplete(t *testing.T) {
	t.Parallel()
	nodes := renderNodes(parseText("version: 2.1\nexecutors:\n  templated:\n    docker: << parameters.containers >>\njobs:\n" +
		"  executor-template:\n    executor: templated\n    steps: [checkout]\n" +
		"  no-images:\n    docker: []\n    steps: [checkout]\n" +
		"  machine-template:\n    machine: << parameters.machine >>\n    steps: [checkout]\n" +
		"  condition-template:\n    machine: true\n    steps:\n      - when: << parameters.steps >>\n      - unless: [x]\n" +
		"  plain:\n    machine: true\n    steps: [checkout]\n"))
	for _, id := range []string{"executor-template", "no-images", "machine-template", "condition-template"} {
		diff(t, id+": complete", jobNode(t, nodes, id)["model_complete"], false)
	}
	for _, id := range []string{"executor-template", "no-images", "machine-template"} {
		diff(t, id+": image", text(jobNode(t, nodes, id)["image"]), "<unknown>")
	}
	diff(t, "condition steps", stepLines(nodes, "condition-template"), slices.Repeat([]string{"unknown|<null>|<unknown>|<null>"}, 2))
	for _, s := range jobSteps(nodes, "condition-template") {
		diff(t, "condition step conditional", s["conditional"], true)
	}
	diff(t, "plain: complete, image", []any{jobNode(t, nodes, "plain")["model_complete"], text(jobNode(t, nodes, "plain")["image"])}, []any{true, "<null>"})
	diff(t, "pipeline complete", pipelineNode(t, nodes)["model_complete"], false)
}

// A value that looks like a credential is redacted in the model.
func TestSecretsAreRedacted(t *testing.T) {
	t.Parallel()
	// The value is assembled so that no credential-shaped literal is in the source.
	secret := "glpat-" + strings.Repeat("aB3dE6gH", 3)[:20]
	out := parseText("jobs:\n  build:\n    machine: true\n    environment:\n      DEPLOY_TOKEN: " + secret +
		"\n    steps:\n      - run: |\n          curl --header \"PRIVATE-TOKEN: " + secret + "\" https://ci.example.com/api\n")
	if got := string(goldenJSON(t, out)); strings.Contains(got, secret) {
		t.Errorf("the model holds the credential:\n%s", got)
	}
	diff(t, "nodes, diagnostics", []int{len(out.Nodes), len(out.Diagnostics)}, []int{3, 0})
	if got := text(env(jobNode(t, renderNodes(out), "build")).(map[string]any)["DEPLOY_TOKEN"]); !strings.HasPrefix(got, "<secret:") {
		t.Errorf("DEPLOY_TOKEN = %q, want a redacted secret", got)
	}
}

// Criterion 4: no input crashes the parser, a failed parse has no nodes,
// and the result stays inside the node limit.
func FuzzCircleciCI(f *testing.F) {
	seeds, err := filepath.Glob(filepath.Join(goldenDir, "*", "config.yml"))
	if err != nil || len(seeds) == 0 {
		f.Fatalf("seeds: %v (%d files)", err, len(seeds))
	}
	for _, s := range seeds {
		data, err := os.ReadFile(s)
		if err != nil {
			f.Fatalf("seed: %v", err)
		}
		f.Add(data)
	}
	f.Add([]byte(aliasBomb()))
	f.Add([]byte(commandBomb(3, 3)))
	f.Add([]byte(workflowBomb(3, 3)))
	f.Add([]byte("orbs: {a: b/c@1, d: {jobs: {}}, e: 7}\ncommands: {x: {steps: [x, {y: {}}, {when: {condition: 1, steps: [x]}}]}}\nexecutors: {e: {docker: [{image: 7}, x]}}\njobs: {j: {executor: {name: e}, steps: [x, a/b, {run: {command: [1]}}]}}\nworkflows: {version: 2, w: {when: {not: pull/}, triggers: [{schedule: {}}], jobs: [j, {j: {context: [1, {}], filters: {branches: {only: [/(/, 7]}}, matrix: {}}}, {a/j: }]}}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec := &recorder{}
		out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
		if len(rec.opened) > 0 {
			t.Fatalf("opened %d files", len(rec.opened))
		}
		if len(out.Unparsed) > 0 && (len(out.Nodes) > 0 || len(out.Diagnostics) == 0) {
			t.Fatalf("unparsed with %d nodes and %d diagnostics", len(out.Nodes), len(out.Diagnostics))
		}
		if len(out.Unparsed) == 0 && (len(out.Nodes) == 0 || out.Nodes[0].Kind != model.KindCIPipeline) {
			t.Fatalf("parsed without a leading ci_pipeline node: %d nodes", len(out.Nodes))
		}
		if len(out.Nodes) > maxNodes+1 {
			t.Fatalf("%d nodes, more than the limit %d", len(out.Nodes), maxNodes)
		}
		for _, n := range out.Nodes {
			if !slices.Contains([]string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}, n.Kind) || n.Unit != testUnit || n.File != entryFile {
				t.Fatalf("node kind %q of unit %q, file %q", n.Kind, n.Unit, n.File)
			}
			if _, err := n.Root().MarshalJSON(); err != nil {
				t.Fatalf("marshal: %v", err)
			}
		}
	})
}
