// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata/golden") //nolint:gochecknoglobals // test flag

const (
	testUnit  = "local/test"
	entryFile = ".gitlab-ci.yml"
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

// recorder is the file-access recorder of the tests: every path the parser
// asks for is recorded before the unit is consulted.
type recorder struct {
	opened []string
	read   func(p string, limit int64) ([]byte, error)
}

func (r *recorder) ReadFile(_ context.Context, p string, limit int64) ([]byte, error) {
	r.opened = append(r.opened, p)
	return r.read(p, limit)
}

// rootReader reads through an os.Root, which refuses every path and link
// that leaves dir.
func rootReader(t *testing.T, dir string) func(string, int64) ([]byte, error) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return func(p string, limit int64) ([]byte, error) {
		f, err := root.Open(filepath.FromSlash(p))
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		return io.ReadAll(io.LimitReader(f, limit))
	}
}

func parseDir(t *testing.T, dir string) (parse.Produced, []string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, entryFile))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	rec := &recorder{read: rootReader(t, dir)}
	out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
	return out, rec.opened
}

func parseFixture(t *testing.T, name string) (parse.Produced, []string) {
	t.Helper()
	return parseDir(t, filepath.Join(goldenDir, name))
}

func parseText(text string) parse.Produced {
	return Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(text)})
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

// stepLines returns the steps of a job as "file|phase|run", in node order.
func stepLines(nodes []map[string]any, job string) []string {
	out := []string{}
	for _, n := range nodesOfKind(nodes, model.KindCIStep) {
		if n["job"] == job {
			out = append(out, text(n["file"])+"|"+text(n["phase"])+"|"+text(n["run"]))
		}
	}
	return out
}

// refLines returns references as "kind|target|pin|resolved|reason".
func refLines(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		reason := ""
		if r, ok := m["reason"]; ok {
			reason = text(r)
		}
		out = append(out, strings.Join([]string{text(m["kind"]), text(m["target"]), text(m["pin"]), text(m["resolved"]), reason}, "|"))
	}
	return out
}

func env(job map[string]any) any {
	rv, _ := job["reachable_variables"].(map[string]any)
	return rv["env"]
}

var mrFork = []any{map[string]any{"name": "merge_request_event", "trust": model.CIFork}} //nolint:gochecknoglobals // immutable expectation

func diff(t *testing.T, what string, got, want any) {
	t.Helper()
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("%s (-want +got):\n%s", what, d)
	}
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
		out, _ := parseFixture(t, e.Name())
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

func TestBasicPipeline(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "basic")
	nodes := renderNodes(out)
	diff(t, "opened", opened, []string(nil))
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	p := pipelineNode(t, nodes)
	diff(t, "pipeline common fields", []any{p["platform"], p["client"], p["file"], p["scope"], p["unit"]},
		[]any{Client, Client, entryFile, "project", testUnit})
	diff(t, "pipeline complete", p["model_complete"], true)
	diff(t, "jobs", jobIDs(nodes), []string{"build", "test", "dynamic-image"})

	build := jobNode(t, nodes, "build")
	const digestImage = "registry.example.com/acme/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	diff(t, "build stage", build["stage"], "build")
	diff(t, "build image (default)", build["image"], digestImage)
	diff(t, "build references", refLines(build["external_references"]), []string{"image|" + digestImage + "|digest|false|external"})
	diff(t, "build steps", stepLines(nodes, "build"), []string{
		".gitlab-ci.yml|before_script|echo prepare", ".gitlab-ci.yml|script|make build", ".gitlab-ci.yml|after_script|echo done",
	})
	diff(t, "build env", env(build), map[string]any{"GLOBAL_FLAG": "1", "DESCRIBED": "described"})
	diff(t, "build secrets", build["reachable_secrets"], []any{"*"})
	diff(t, "build position", build["position"], map[string]any{"line": float64(14), "column": float64(1)})

	test := jobNode(t, nodes, "test")
	diff(t, "test image", test["image"], "golang:1.24")
	diff(t, "test references", refLines(test["external_references"]), []string{
		"image|golang:1.24|exact_version|false|external", "service|postgres:16|exact_version|false|external", "service|redis|none|false|external",
	})
	diff(t, "test steps (own empty before_script wins)", stepLines(nodes, "test"), []string{".gitlab-ci.yml|script|go test ./..."})
	diff(t, "test env", env(test), map[string]any{"GLOBAL_FLAG": "1", "DESCRIBED": "described", "MODE": "unit"})
	diff(t, "test secrets", test["reachable_secrets"], []any{"*", "DATABASE_PASSWORD", "VAULT_ID_TOKEN"})

	dyn := jobNode(t, nodes, "dynamic-image")
	diff(t, "dynamic image pin", refLines(dyn["external_references"]), []string{"image|$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG|<unknown>|false|external"})
	diff(t, "block scalar is one step", stepLines(nodes, "dynamic-image"), []string{
		".gitlab-ci.yml|before_script|echo prepare", ".gitlab-ci.yml|script|echo first line\necho second line\n",
	})
	for _, j := range nodesOfKind(nodes, model.KindCIJob) {
		for _, field := range []string{"token_scope", "agent_steps", "triggers"} {
			if text(j[field]) != "<unknown>" {
				t.Errorf("job %v: %s = %v, want Unknown", j["id"], field, j[field])
			}
		}
	}
}

func TestIncludes(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "includes")
	nodes := renderNodes(out)
	diff(t, "opened", opened, []string{"ci/build.yml", "ci/nested.yml", "ci/plain.yml"})
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	want := []string{
		"local|/ci/build.yml|commit|true|",
		"local|ci/nested.yml|commit|true|",
		"project|/templates/lint.yml|commit|false|external",
		"project|/templates/deploy.yml|commit|false|external",
		"project|/jobs.yml|none|false|external",
		"project|/release.yml|exact_version|false|external",
		"project|/branch.yml|none|false|external",
		"remote|https://ci.example.com/templates/scan.yml|digest|false|external",
		"remote|https://ci.example.com/templates/unpinned.yml|none|false|external",
		"template|Jobs/SAST.gitlab-ci.yml|none|false|external",
		"component|$CI_SERVER_FQDN/acme/components/scan@1.2.3|exact_version|false|external",
		"component|gitlab.example.com/acme/components/lint@~latest|range|false|external",
		"component|gitlab.example.com/acme/components/build@" + sha + "|commit|false|external",
		"component|gitlab.example.com/acme/components/test@1.2|range|false|external",
		"component|gitlab.example.com/acme/components/dynamic@$COMPONENT_VERSION|<unknown>|false|external",
		"local|ci/plain.yml|commit|true|",
		"remote|https://ci.example.com/templates/string-form.yml|none|false|external",
	}
	p := pipelineNode(t, nodes)
	diff(t, "includes", refLines(p["includes"]), want)
	external := slices.DeleteFunc(slices.Clone(want), func(s string) bool { return strings.HasPrefix(s, "local|") })
	diff(t, "external references", refLines(p["external_references"]), external)
	diff(t, "pipeline complete", p["model_complete"], false)

	list, _ := p["includes"].([]any)
	first, _ := list[2].(map[string]any)
	diff(t, "project include", []any{first["project"], first["ref"], first["file"]}, []any{"acme/pipelines", sha, entryFile})
	nested, _ := list[1].(map[string]any)
	diff(t, "nested include is named by the including file", nested["file"], "ci/build.yml")

	diff(t, "jobs", jobIDs(nodes), []string{"lint", "build", "plain"})
	build := jobNode(t, nodes, "build")
	diff(t, "the including file wins, the rest is merged", env(build), map[string]any{"TARGET": "release", "ARCH": "amd64"})
	diff(t, "build file", build["file"], entryFile)
	diff(t, "build image", build["image"], "alpine:3.20")
	diff(t, "build steps keep their file", stepLines(nodes, "build"), []string{"ci/build.yml|script|make $TARGET"})
	diff(t, "lint file", jobNode(t, nodes, "lint")["file"], "ci/nested.yml")
	diff(t, "lint steps", stepLines(nodes, "lint"), []string{"ci/nested.yml|before_script|echo nested", "ci/nested.yml|script|make lint"})
	diff(t, "plain file", jobNode(t, nodes, "plain")["file"], "ci/plain.yml")
	diff(t, "job of an incomplete pipeline", build["model_complete"], false)
}

func TestExtendsAndAnchors(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "extends-anchors")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	diff(t, "hidden jobs are no nodes", jobIDs(nodes), []string{"single", "multi", "anchored", "referenced", "missing-base", "loop-a", "loop-b"})

	single := jobNode(t, nodes, "single")
	diff(t, "single env", env(single), map[string]any{"A": "base", "B": "middle", "C": "single"})
	diff(t, "single steps", stepLines(nodes, "single"), []string{".gitlab-ci.yml|before_script|echo middle", ".gitlab-ci.yml|script|echo base"})
	diff(t, "single extends", []any{single["extends"], single["extends_unresolved"], single["model_complete"]},
		[]any{[]any{".middle"}, []any{}, true})
	diff(t, "single image", single["image"], nil)

	multi := jobNode(t, nodes, "multi")
	diff(t, "multi env (later base wins)", env(multi), map[string]any{"A": "other", "B": "base"})
	diff(t, "multi image", multi["image"], "node:22")
	diff(t, "multi steps (own script replaces)", stepLines(nodes, "multi"), []string{".gitlab-ci.yml|script|echo multi"})

	diff(t, "anchored image (merge key)", jobNode(t, nodes, "anchored")["image"], "ruby:3.3")
	diff(t, "anchored steps (alias flattened)", stepLines(nodes, "anchored"), []string{
		".gitlab-ci.yml|script|bundle install", ".gitlab-ci.yml|script|bundle exec rake db:setup", ".gitlab-ci.yml|script|bundle exec rspec",
	})
	diff(t, "!reference is not expanded", stepLines(nodes, "referenced"), []string{".gitlab-ci.yml|script|<unknown>", ".gitlab-ci.yml|script|echo after"})

	missing := jobNode(t, nodes, "missing-base")
	diff(t, "missing base", []any{missing["extends_unresolved"], missing["model_complete"]}, []any{[]any{".does-not-exist"}, false})
	diff(t, "missing base image", text(missing["image"]), "<unknown>")
	diff(t, "missing base steps", stepLines(nodes, "missing-base"), []string{".gitlab-ci.yml|script|echo own"})
	for _, id := range []string{"loop-a", "loop-b"} {
		j := jobNode(t, nodes, id)
		if un, _ := j["extends_unresolved"].([]any); len(un) == 0 || j["model_complete"] != false {
			t.Errorf("%s: extends cycle not refused: unresolved %v, complete %v", id, j["extends_unresolved"], j["model_complete"])
		}
	}
}

func TestTriggerClass(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "triggers")
	nodes := renderNodes(out)
	for _, tc := range []struct {
		job  string
		mr   bool
		fork bool
	}{
		{"mr-rules", true, false},
		{"mr-only", true, false},
		{"mr-only-refs", true, false},
		{"mr-except", true, false},
		{"fork-rule", true, true},
		{"branch-only", false, false},
		{"plain", false, false},
	} {
		j := jobNode(t, nodes, tc.job)
		if tc.mr {
			diff(t, tc.job+" triggers", j["triggers"], any(mrFork))
		} else {
			diff(t, tc.job+" triggers", j["triggers"], any(map[string]any{"$unknown": "ci_trigger_not_derived"}))
		}
		diff(t, tc.job+" fork_condition", j["fork_condition"], tc.fork)
		for _, s := range nodesOfKind(nodes, model.KindCIStep) {
			if s["job"] == tc.job {
				diff(t, tc.job+" step triggers", s["triggers"], j["triggers"])
			}
		}
	}
	diff(t, "pipeline triggers (a job selects merge requests)", pipelineNode(t, nodes)["triggers"], any(mrFork))

	out, _ = parseFixture(t, "triggers-workflow")
	nodes = renderNodes(out)
	diff(t, "workflow rules reach every job", jobNode(t, nodes, "plain")["triggers"], any(mrFork))
	diff(t, "workflow rules reach the pipeline", pipelineNode(t, nodes)["triggers"], any(mrFork))
}

// unresolvedWant are the includes of the fixture "unresolved", in order.
func unresolvedWant() []string {
	return []string{
		"local|ci/a.yml|commit|true|",
		"local|ci/b.yml|commit|true|",
		"local|/ci/a.yml|<unknown>|false|cycle",
		"local|ci/d1.yml|commit|true|",
		"local|ci/d2.yml|commit|true|",
		"local|ci/d3.yml|commit|true|",
		"local|ci/d4.yml|commit|true|",
		"local|ci/d5.yml|commit|true|",
		"local|ci/d6.yml|<unknown>|false|depth",
		"local|../outside.yml|<unknown>|false|outside_unit",
		"local|/../../outside.yml|<unknown>|false|outside_unit",
		"local|//etc/outside.yml|<unknown>|false|outside_unit",
		"local|ci/../../outside.yml|<unknown>|false|outside_unit",
		"local|ci/missing.yml|<unknown>|false|not_found",
		"local|ci/*.yml|<unknown>|false|wildcard",
		"local|ci/$TARGET.yml|<unknown>|false|variable",
		"local|ci/broken.yml|<unknown>|false|parse_failed",
		"template|Security/Secret-Detection.gitlab-ci.yml|none|false|external",
	}
}

func unresolvedOpened() []string {
	return []string{"ci/a.yml", "ci/b.yml", "ci/d1.yml", "ci/d2.yml", "ci/d3.yml", "ci/d4.yml", "ci/d5.yml", "ci/missing.yml", "ci/broken.yml"}
}

// diagLines returns the diagnostics as "code|path|message"; the message of a
// parse_error is left out, since it comes from the YAML parser.
func diagLines(out parse.Produced) []string {
	got := []string{}
	for _, d := range out.Diagnostics {
		msg := d.Message
		if d.Code == parse.CodeParseError {
			msg = ""
		}
		got = append(got, string(d.Code)+"|"+d.Path+"|"+msg)
	}
	return got
}

// Criterion 2: an include outside the unit, behind a cycle or beyond the
// depth limit, and every template, is recorded as unresolved.
func TestUnresolvedIncludes(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "unresolved")
	nodes := renderNodes(out)
	p := pipelineNode(t, nodes)
	diff(t, "includes", refLines(p["includes"]), unresolvedWant())
	diff(t, "opened", opened, unresolvedOpened())
	diff(t, "pipeline complete", p["model_complete"], false)
	diff(t, "jobs", jobIDs(nodes), []string{"b-job", "a-job", "d5-job", "d4-job", "d3-job", "d2-job", "d1-job", "job"})
	for _, j := range nodesOfKind(nodes, model.KindCIJob) {
		diff(t, fmt.Sprintf("job %v complete", j["id"]), j["model_complete"], false)
	}
	diff(t, "extends of a template job", jobNode(t, nodes, "job")["extends_unresolved"], any([]any{".from-template"}))
	diff(t, "diagnostics", diagLines(out), []string{
		"parse_limit_exceeded|ci/d5.yml|limit: include_depth",
		"parse_error|ci/broken.yml|",
	})
	diff(t, "unparsed", len(out.Unparsed), 0)

	// Without a reader no local include is resolved.
	data, err := os.ReadFile(filepath.Join(goldenDir, "includes", entryFile))
	if err != nil {
		t.Fatal(err)
	}
	p = pipelineNode(t, renderNodes(parseText(string(data))))
	diff(t, "no reader", refLines(p["includes"])[0], "local|/ci/build.yml|<unknown>|false|no_reader")
}

// Criterion 2, security: nothing outside the unit is opened. The unit is a
// directory beside a file that every escaping include names; the recorder
// sees each path before the unit is consulted. The second reader answers
// any path, so that only the parser stands between an include and the file.
func TestNoReadOutsideUnit(t *testing.T) {
	t.Parallel()
	const leak = "leaked-job:\n  script: [echo LEAKED]\n"
	tmp := t.TempDir()
	unit := filepath.Join(tmp, "unit")
	if err := os.CopyFS(unit, os.DirFS(filepath.Join(goldenDir, "unresolved"))); err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "outside.yml"), []byte(leak), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(unit, entryFile))
	if err != nil {
		t.Fatal(err)
	}
	wantOpened := unresolvedOpened()
	// A link inside the unit to the file outside: the name is inside, the
	// unit reader refuses the target. Without the right to create links
	// the other cases still run.
	if err := os.Symlink(filepath.Join("..", "..", "outside.yml"), filepath.Join(unit, "ci", "link.yml")); err == nil {
		data = bytes.Replace(data, []byte("  - template:"), []byte("  - local: ci/link.yml\n  - template:"), 1)
		wantOpened = append(wantOpened, "ci/link.yml")
	} else {
		t.Logf("no symbolic link created: %v", err)
	}

	readers := map[string]func(string, int64) ([]byte, error){
		"unit root": rootReader(t, unit),
		"answers any path": func(p string, _ int64) ([]byte, error) {
			if strings.HasPrefix(p, "ci/d") || p == "ci/a.yml" || p == "ci/b.yml" {
				return os.ReadFile(filepath.Join(unit, filepath.FromSlash(p)))
			}
			return []byte(leak), nil
		},
	}
	for name, read := range readers {
		rec := &recorder{read: read}
		out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
		diff(t, name+": opened", rec.opened, wantOpened)
		for _, p := range rec.opened {
			if !fs.ValidPath(p) || strings.ContainsAny(p, `\:`) || !strings.HasPrefix(p, "ci/") {
				t.Errorf("%s: opened %q, which is not a path inside the unit", name, p)
			}
		}
		p := pipelineNode(t, renderNodes(out))
		for _, line := range refLines(p["includes"]) {
			if strings.Contains(line, "outside.yml") && !strings.HasSuffix(line, "|false|outside_unit") {
				t.Errorf("%s: include %s is not recorded as unresolved", name, line)
			}
		}
		if name == "unit root" {
			if strings.Contains(string(goldenJSON(t, out)), "LEAKED") || slices.Contains(jobIDs(renderNodes(out)), "leaked-job") {
				t.Errorf("content from outside the unit reached the model")
			}
			if len(wantOpened) > len(unresolvedOpened()) && !slices.Contains(refLines(p["includes"]), "local|ci/link.yml|<unknown>|false|unreadable") {
				t.Errorf("link out of the unit: includes = %v", refLines(p["includes"]))
			}
		}
	}
}

func aliasBomb() string {
	var b strings.Builder
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i <= 9; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [*a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d, *a%d]\n", i, i, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1)
	}
	b.WriteString("job:\n  script: *a9\n")
	return b.String()
}

// extendsBomb is n hidden jobs of m keys each; every job extends all the
// jobs before it, so that the expanded size grows with n*n*m.
func extendsBomb(n, m int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, ".j%d:\n", i)
		if i > 0 {
			b.WriteString("  extends: [")
			for j := range i {
				fmt.Fprintf(&b, ".j%d,", j)
			}
			b.WriteString("]\n")
		}
		for k := range m {
			fmt.Fprintf(&b, "  k%d_%d: v\n", i, k)
		}
	}
	fmt.Fprintf(&b, "job:\n  extends: .j%d\n  script: [echo]\n", n-1)
	return b.String()
}

// triggerBomb is n jobs that extend one trigger: with m included files, so
// that the number of references grows with n*m.
func triggerBomb(n, m int) string {
	var b strings.Builder
	b.WriteString(".t:\n  trigger:\n    include:\n      - project: acme/a\n        file: [" + strings.Repeat("x,", m) + "]\n")
	for i := range n {
		fmt.Fprintf(&b, "j%d: {extends: .t}\n", i)
	}
	return b.String()
}

// Criterion 3: a YAML bomb and a 6 MB file are refused with a diagnostic
// and without nodes, inside the memory bound of the scan (300 MB resident;
// the test bounds everything allocated during one parse).
func TestBombs(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
	const maxAlloc = 256 << 20
	sixMB := strings.Repeat("key: value\n", (6<<20)/11+1)
	includeEntry := "include:\n  - local: big.yml\njob:\n  script: [echo job]\n"
	for _, tc := range []struct {
		name     string
		entry    string
		included string
		code     parse.Code
		limit    parse.Limit
	}{
		{name: "six megabytes", entry: sixMB, code: parse.CodeFileTooLarge},
		{name: "alias bomb", entry: aliasBomb(), code: parse.CodeParseLimitExceeded, limit: parse.LimitYAMLAliases},
		{name: "nesting", entry: "job: " + strings.Repeat("[", 200) + strings.Repeat("]", 200) + "\n", code: parse.CodeParseLimitExceeded, limit: parse.LimitDepth},
		{name: "extends fan-in", entry: extendsBomb(120, 100), code: parse.CodeParseLimitExceeded, limit: parse.LimitYAMLNodes},
		{name: "trigger fan-out", entry: triggerBomb(2000, 5000), code: parse.CodeParseLimitExceeded, limit: parse.LimitYAMLNodes},
		{name: "included six megabytes", entry: includeEntry, included: sixMB, code: parse.CodeFileTooLarge},
		{name: "included alias bomb", entry: includeEntry, included: aliasBomb(), code: parse.CodeParseLimitExceeded, limit: parse.LimitYAMLAliases},
	} {
		t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
			rec := &recorder{read: func(_ string, limit int64) ([]byte, error) {
				return []byte(tc.included[:min(int64(len(tc.included)), limit)]), nil
			}}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(tc.entry), ReadFile: rec.ReadFile})
			runtime.ReadMemStats(&after)
			got := after.TotalAlloc - before.TotalAlloc
			t.Logf("allocated %d KiB during the parse", got>>10)
			if got > maxAlloc {
				t.Errorf("allocated %d bytes, more than %d", got, maxAlloc)
			}
			if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || out.Diagnostics[0].Limit != tc.limit {
				t.Fatalf("diagnostics = %+v, want one %s (limit %q)", out.Diagnostics, tc.code, tc.limit)
			}
			if strings.Contains(out.Diagnostics[0].Message, "value") {
				t.Errorf("diagnostic echoes the input: %q", out.Diagnostics[0].Message)
			}
			if tc.included == "" {
				diff(t, "path", out.Diagnostics[0].Path, entryFile)
				diff(t, "nodes", len(out.Nodes), 0)
				diff(t, "unparsed", out.Unparsed, []parse.Unparsed{{
					Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep},
				}})
				return
			}
			// A refused include leaves the pipeline incomplete, never clean.
			diff(t, "path", out.Diagnostics[0].Path, "big.yml")
			nodes := renderNodes(out)
			p := pipelineNode(t, nodes)
			diff(t, "includes", refLines(p["includes"]), []string{"local|big.yml|<unknown>|false|parse_failed"})
			diff(t, "pipeline complete", p["model_complete"], false)
			diff(t, "job complete", jobNode(t, nodes, "job")["model_complete"], false)
		})
	}
}

// A file that fails to parse gives a diagnostic, no node and the record that
// its kinds are not assessed; the diagnostic never quotes the input.
func TestParseFailureFailsClosed(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name, data string
		ctx        context.Context //nolint:containedctx // table of contexts under test
		code       parse.Code
	}{
		{name: "syntax", data: "job:\n  script: [echo SENSITIVE_MARKER\nother: x\n", code: parse.CodeParseError},
		{name: "list at the top", data: "- SENSITIVE_MARKER\n- b\n", code: parse.CodeParseError},
		{name: "scalar at the top", data: "SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "job is a list", data: "job: [SENSITIVE_MARKER]\n", code: parse.CodeParseError},
		{name: "job is a scalar", data: "job: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "include is a number", data: "include: 7\njob:\n  script: [echo]\n", code: parse.CodeParseError},
		{name: "cancelled", data: "job:\n  script: [echo]\n", ctx: cancelled, code: parse.CodeParseTimeout},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		out := Parse(ctx, Input{Unit: testUnit, Path: entryFile, Data: []byte(tc.data)})
		diff(t, tc.name+": nodes", len(out.Nodes), 0)
		diff(t, tc.name+": unparsed", out.Unparsed, []parse.Unparsed{{
			Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep},
		}})
		if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || out.Diagnostics[0].Class != parse.ClassError {
			t.Errorf("%s: diagnostics = %+v, want one %s of class error", tc.name, out.Diagnostics, tc.code)
			continue
		}
		d := out.Diagnostics[0]
		if d.Unit != testUnit || d.Path != entryFile || strings.Contains(d.Message, "SENSITIVE_MARKER") {
			t.Errorf("%s: diagnostic %+v: wrong location or the input is quoted", tc.name, d)
		}
	}

	// An empty file is a pipeline without jobs, not a failure.
	out := parseText("")
	diff(t, "empty file: kinds", len(nodesOfKind(renderNodes(out), model.KindCIPipeline)), 1)
	diff(t, "empty file: nodes, diagnostics, unparsed", []int{len(out.Nodes), len(out.Diagnostics), len(out.Unparsed)}, []int{1, 0, 0})

	// A reader that fails for another reason than absence is unresolved too.
	out = Parse(context.Background(), Input{
		Unit: testUnit, Path: entryFile, Data: []byte("include: x.yml\n"),
		ReadFile: func(context.Context, string, int64) ([]byte, error) { return nil, errors.New("denied") },
	})
	diff(t, "failing reader", refLines(pipelineNode(t, renderNodes(out))["includes"]), []string{"local|x.yml|<unknown>|false|unreadable"})
}

// A spec: header is a document of its own; the jobs are in the document after
// it, in the entry file and in a local include. Any other file of more than
// one document is refused rather than modelled from its first document.
func TestSpecHeader(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "spec-header")
	nodes := renderNodes(out)
	diff(t, "opened", opened, []string{"ci/deploy.yml"})
	diff(t, "diagnostics", out.Diagnostics, []parse.Diagnostic(nil))
	diff(t, "unparsed", out.Unparsed, []parse.Unparsed(nil))
	p := pipelineNode(t, nodes)
	diff(t, "pipeline complete", p["model_complete"], true)
	diff(t, "includes", refLines(p["includes"]), []string{"local|/ci/deploy.yml|commit|true|"})
	diff(t, "jobs", jobIDs(nodes), []string{"deploy", "build"})
	diff(t, "build position", jobNode(t, nodes, "build")["position"], map[string]any{"line": float64(11), "column": float64(1)})
	diff(t, "deploy position", jobNode(t, nodes, "deploy")["position"], map[string]any{"line": float64(8), "column": float64(1)})
	diff(t, "deploy steps", stepLines(nodes, "deploy"), []string{"ci/deploy.yml|script|./deploy.sh"})

	header := "spec:\n  inputs:\n    a:\n      default: x\n"
	for _, tc := range []struct{ name, data string }{
		{name: "two documents without a header", data: "a:\n  script: [echo]\n---\nb:\n  script: [echo SENSITIVE_MARKER]\n"},
		{name: "header with jobs beside it", data: "spec:\n  inputs: {}\na:\n  script: [echo]\n---\nb:\n  script: [echo]\n"},
		{name: "three documents", data: header + "---\na:\n  script: [echo]\n---\nb:\n  script: [echo SENSITIVE_MARKER]\n"},
		{name: "unparsable content", data: header + "---\nb:\n  script: [echo SENSITIVE_MARKER\n"},
	} {
		out := parseText(tc.data)
		diff(t, tc.name+": nodes", len(out.Nodes), 0)
		diff(t, tc.name+": unparsed", out.Unparsed, []parse.Unparsed{{
			Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep},
		}})
		if !slices.ContainsFunc(out.Diagnostics, func(d parse.Diagnostic) bool { return d.Code == parse.CodeParseError }) {
			t.Errorf("%s: diagnostics = %+v, want a parse_error", tc.name, out.Diagnostics)
		}
		for _, d := range out.Diagnostics {
			if strings.Contains(d.Message, "SENSITIVE_MARKER") {
				t.Errorf("%s: diagnostic quotes the input: %+v", tc.name, d)
			}
		}
	}

	// A local include of two documents without a header is not resolved.
	out = Parse(context.Background(), Input{
		Unit: testUnit, Path: entryFile, Data: []byte("include: two.yml\nmain:\n  script: [echo]\n"),
		ReadFile: func(context.Context, string, int64) ([]byte, error) {
			return []byte("a:\n  script: [echo]\n---\nb:\n  script: [echo]\n"), nil
		},
	})
	p = pipelineNode(t, renderNodes(out))
	diff(t, "two-document include", refLines(p["includes"]), []string{"local|two.yml|<unknown>|false|parse_failed"})
	diff(t, "two-document include: complete", p["model_complete"], false)
}

// A value that looks like a credential is redacted in the model.
func TestSecretsAreRedacted(t *testing.T) {
	t.Parallel()
	// The value is assembled so that no credential-shaped literal is in the source.
	token := "glpat-" + strings.Repeat("aB3dE6gH", 3)[:20]
	out := parseText("variables:\n  DEPLOY_TOKEN: " + token + "\njob:\n  script:\n    - curl --header \"PRIVATE-TOKEN: " + token + "\" https://gitlab.example.com/api\n")
	if got := string(goldenJSON(t, out)); strings.Contains(got, token) {
		t.Errorf("the model holds the credential:\n%s", got)
	}
	diff(t, "nodes", len(out.Nodes), 3)
}

// Criterion 4: no input crashes the parser, a failed parse has no nodes,
// and the parser never asks for a path outside the unit.
//
// Stretches of 0 execs/sec are the fuzzing engine minimising an interesting
// input, not a slow parse: with -fuzzminimizetime 1x the rate stays level.
func FuzzGitlabCI(f *testing.F) {
	seeds := os.DirFS(goldenDir)
	err := fs.WalkDir(seeds, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		data, err := fs.ReadFile(seeds, p)
		if err == nil {
			f.Add(data)
		}
		return err
	})
	if err != nil {
		f.Fatalf("seeds: %v", err)
	}
	f.Add([]byte(aliasBomb()))
	f.Add([]byte(extendsBomb(6, 3)))
	f.Add([]byte("include: [a.yml, b.yml, {local: ../c.yml}, {project: p, file: [x, y], ref: v1}]\n.a: &a {extends: [.a, job]}\njob: {<<: *a, script: [[!reference [x, y]]], rules: [{if: $CI_MERGE_REQUEST_SOURCE_PROJECT_ID}]}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Every include is answered with the input itself, eight times at
		// most: enough for a cycle and the depth limit, without making one
		// execution cost 150 parses.
		served := 0
		rec := &recorder{read: func(_ string, limit int64) ([]byte, error) {
			if served++; served > 8 {
				return nil, fs.ErrNotExist
			}
			return data[:min(int64(len(data)), limit)], nil
		}}
		out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
		for _, p := range rec.opened {
			if !fs.ValidPath(p) || strings.ContainsAny(p, "\\\x00") {
				t.Fatalf("asked for %q", p)
			}
		}
		if len(rec.opened) > MaxIncludeFiles {
			t.Fatalf("%d files read, more than %d", len(rec.opened), MaxIncludeFiles)
		}
		if len(out.Unparsed) > 0 && (len(out.Nodes) > 0 || len(out.Diagnostics) == 0) {
			t.Fatalf("unparsed with %d nodes and %d diagnostics", len(out.Nodes), len(out.Diagnostics))
		}
		if len(out.Unparsed) == 0 && (len(out.Nodes) == 0 || out.Nodes[0].Kind != model.KindCIPipeline) {
			t.Fatalf("parsed without a leading ci_pipeline node: %d nodes", len(out.Nodes))
		}
		for _, n := range out.Nodes {
			if !slices.Contains([]string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}, n.Kind) || n.Unit != testUnit {
				t.Fatalf("node kind %q of unit %q", n.Kind, n.Unit)
			}
			if _, err := n.Root().MarshalJSON(); err != nil {
				t.Fatalf("marshal: %v", err)
			}
		}
	})
}
