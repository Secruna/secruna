// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cibitbucket

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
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
	entryFile = "bitbucket-pipelines.yml"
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
// asks the unit for is recorded, and answered with a pipeline whose job
// would be visible in the model.
type recorder struct{ opened []string }

func (r *recorder) ReadFile(_ context.Context, p string, _ int64) ([]byte, error) {
	r.opened = append(r.opened, p)
	return []byte("pipelines:\n  default:\n    - step:\n        name: LEAKED\n        script: [echo LEAKED]\n"), nil
}

func parseData(data []byte) (parse.Produced, []string) {
	rec := &recorder{}
	out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: data, ReadFile: rec.ReadFile})
	return out, rec.opened
}

func parseFixture(t *testing.T, name string) (parse.Produced, []string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(goldenDir, name, entryFile))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return parseData(data)
}

func nodesOfKind(nodes []map[string]any, kind string) []map[string]any {
	out := []map[string]any{}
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
	if len(ps) != 1 || len(nodes) == 0 || nodes[0]["kind"] != model.KindCIPipeline {
		t.Fatalf("want one ci_pipeline node, the first of the result; got %d of %d nodes", len(ps), len(nodes))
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
	t.Fatalf("no ci_job %q among %v", id, jobIDs(nodes))
	return nil
}

func jobIDs(nodes []map[string]any) []string {
	out := []string{}
	for _, n := range nodesOfKind(nodes, model.KindCIJob) {
		out = append(out, text(n["id"]))
	}
	return out
}

// text renders a value on one line: Unknown as <unknown>, null as <null>.
func text(v any) string {
	switch x := v.(type) {
	case nil:
		return "<null>"
	case string:
		return x
	case map[string]any:
		if _, ok := x["$unknown"]; ok {
			return "<unknown>"
		}
	}
	return fmt.Sprint(v)
}

// stepLines are the steps of a job as "phase|run" or "phase|pipe <target>".
func stepLines(nodes []map[string]any, job string) []string {
	out := []string{}
	for _, n := range nodesOfKind(nodes, model.KindCIStep) {
		switch {
		case n["job"] != job:
		case n["pipe"] != nil:
			out = append(out, text(n["phase"])+"|pipe "+text(n["pipe"]))
		default:
			out = append(out, text(n["phase"])+"|"+text(n["run"]))
		}
	}
	return out
}

// refLines are references as "kind|target|pin|version|resolved".
func refLines(v any) []string {
	out := []string{}
	refs, _ := v.([]any)
	for _, r := range refs {
		m, _ := r.(map[string]any)
		out = append(out, strings.Join([]string{
			text(m["kind"]), text(m["target"]), text(m["pin"]), text(m["version"]), text(m["resolved"]),
		}, "|"))
	}
	return out
}

// triggerLines are triggers as "name=trust".
func triggerLines(v any) []string {
	out := []string{}
	ts, _ := v.([]any)
	for _, tr := range ts {
		m, _ := tr.(map[string]any)
		out = append(out, text(m["name"])+"="+text(m["trust"]))
	}
	return out
}

func diff(t *testing.T, what string, got, want any) {
	t.Helper()
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("%s (-want +got):\n%s", what, d)
	}
}

// Criterion 1: every fixture of testdata/golden produces its golden model.
func TestGolden(t *testing.T) {
	t.Parallel()
	dirs, err := os.ReadDir(goldenDir)
	if err != nil || len(dirs) < 3 {
		t.Fatalf("fixtures: %d found, %v", len(dirs), err)
	}
	for _, d := range dirs {
		t.Run(d.Name(), func(t *testing.T) {
			t.Parallel()
			out, opened := parseFixture(t, d.Name())
			diff(t, "files opened", len(opened), 0)
			if len(out.Nodes) == 0 || len(out.Unparsed) != 0 {
				t.Fatalf("%d nodes, unparsed %v, diagnostics %v; want a parsed pipeline", len(out.Nodes), out.Unparsed, out.Diagnostics)
			}
			got := goldenJSON(t, out)
			file := filepath.Join(goldenDir, d.Name(), "golden.json")
			if *update {
				if err := os.WriteFile(file, got, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("golden file: %v (run the test with -update to write it)", err)
			}
			diff(t, "golden model", string(got), string(want))
		})
	}
}

const (
	digestA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// Criterion 1, by construct: sections and their trigger class, steps of
// definitions, pipes with their version, images, oidc, parallel groups,
// stages and the variables of a custom pipeline.
func TestConstructs(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "constructs")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	for _, n := range nodes {
		diff(t, "platform", n["platform"], "bitbucket-pipelines")
		diff(t, "file", n["file"], entryFile)
		if pos, _ := n["position"].(map[string]any); pos == nil || pos["line"] == float64(0) {
			t.Errorf("node %v of kind %v has no position", n["id"], n["kind"])
		}
	}

	p := pipelineNode(t, nodes)
	diff(t, "pipelines", p["pipelines"], []any{"default", "branches/main", "tags/v*", "pull-requests/**", "custom/release"})
	diff(t, "pipeline triggers", triggerLines(p["triggers"]), []string{
		"default=trusted", "branches=trusted", "tags=trusted", "pull-requests=trusted", "custom=untrusted_contributor",
	})
	diff(t, "pipeline complete", p["model_complete"], true)
	diff(t, "pipeline references", refLines(p["external_references"]), []string{})

	diff(t, "jobs", jobIDs(nodes), []string{
		"default/0", "branches/main/0", "branches/main/1", "tags/v*/0",
		"pull-requests/**/0", "pull-requests/**/1", "custom/release/0",
	})
	for id, want := range map[string]string{
		"default/0": "default=trusted", "branches/main/1": "branches=trusted", "tags/v*/0": "tags=trusted",
		"pull-requests/**/0": "pull-requests=trusted", "custom/release/0": "custom=untrusted_contributor",
	} {
		diff(t, id+" triggers", triggerLines(jobNode(t, nodes, id)["triggers"]), []string{want})
	}

	// A step of definitions, used through an alias: the global image.
	build := jobNode(t, nodes, "default/0")
	diff(t, "build name", build["name"], "Build")
	diff(t, "build image", build["image"], "node:20.11.1")
	diff(t, "build references", refLines(build["external_references"]), []string{"image|node:20.11.1|exact_version|<null>|false"})
	diff(t, "build oidc", build["oidc"], false)
	diff(t, "build secrets", build["reachable_secrets"], []any{"*"})
	diff(t, "build steps", stepLines(nodes, "default/0"), []string{"script|npm ci", "script|npm run build"})
	diff(t, "build pattern", build["pattern"], nil)
	diff(t, "same step in a parallel group", stepLines(nodes, "pull-requests/**/1"), stepLines(nodes, "default/0"))

	// The same step through a merge key, with keys replaced and added.
	deploy := jobNode(t, nodes, "branches/main/1")
	image := "registry.example.com/acme/deploy@" + digestA
	diff(t, "deploy name", deploy["name"], "Deploy main")
	diff(t, "deploy pattern", deploy["pattern"], "main")
	diff(t, "deploy image", deploy["image"], image)
	diff(t, "deploy oidc", deploy["oidc"], true)
	diff(t, "deploy secrets", deploy["reachable_secrets"], []any{"*", "BITBUCKET_STEP_OIDC_TOKEN"})
	diff(t, "deploy environment", deploy["deployment"], "production")
	diff(t, "deploy trigger", deploy["step_trigger"], "manual")
	diff(t, "deploy references", refLines(deploy["external_references"]), []string{
		"image|" + image + "|digest|<null>|false", "pipe|acme/deploy-pipe:1.4.2|exact_version|1.4.2|false",
	})
	diff(t, "deploy steps", stepLines(nodes, "branches/main/1"), []string{"script|pipe acme/deploy-pipe:1.4.2", "after-script|echo done"})
	diff(t, "tag deploy name", jobNode(t, nodes, "tags/v*/0")["name"], "Deploy")
	for _, n := range nodesOfKind(nodes, model.KindCIStep) {
		if n["job"] == "branches/main/1" && n["pipe"] != nil {
			diff(t, "pipe variables", n["pipe_variables"], map[string]any{"ROLE": "$DEPLOY_ROLE", "TARGET": "production"})
			diff(t, "pipe step references", refLines(n["external_references"]), []string{"pipe|acme/deploy-pipe:1.4.2|exact_version|1.4.2|false"})
			diff(t, "pipe step run", n["run"], nil)
		}
	}

	// An image written as a mapping keeps its name.
	lint := jobNode(t, nodes, "pull-requests/**/0")
	diff(t, "lint image", lint["image"], "registry.example.com/acme/lint:latest")
	diff(t, "lint references", refLines(lint["external_references"]), []string{"image|registry.example.com/acme/lint:latest|none|<null>|false"})

	// A custom pipeline: its variables, a stage and pipes named as images.
	publish := jobNode(t, nodes, "custom/release/0")
	diff(t, "publish stage", publish["stage"], "Release")
	diff(t, "publish environment", publish["deployment"], "staging")
	diff(t, "publish runner", publish["runs_on"], []any{"self.hosted", "linux"})
	vars, _ := publish["reachable_variables"].(map[string]any)
	diff(t, "publish variables", vars["env"], map[string]any{
		"VERSION": map[string]any{"$unknown": "ci_value_set_at_start"}, "CHANNEL": map[string]any{"$unknown": "ci_value_set_at_start"},
	})
	diff(t, "publish references", refLines(publish["external_references"]), []string{
		"image|node:20.11.1|exact_version|<null>|false",
		"pipe|docker://acme/notify:2|range|2|false",
		"pipe|docker://acme/report@" + digestB + "|digest|" + digestB + "|false",
	})
	diff(t, "variables of another pipeline", jobNode(t, nodes, "default/0")["reachable_variables"].(map[string]any)["env"], map[string]any{})
}

// Anchors, aliases and merge keys are expanded before a step is read.
func TestAnchors(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "anchors")
	nodes := renderNodes(out)
	diff(t, "jobs", jobIDs(nodes), []string{"default/0", "default/1", "branches/release/*/0", "branches/release/*/1"})
	install := "script|apt-get install -y make"
	diff(t, "merged step", stepLines(nodes, "default/0"), []string{install, "script|make test"})
	diff(t, "replaced image", jobNode(t, nodes, "default/0")["image"], "golang:1.24.1")
	diff(t, "replaced script", stepLines(nodes, "default/1"), []string{"script|make vet", "script|make test"})
	diff(t, "kept image", jobNode(t, nodes, "default/1")["image"], "golang:1.23")
	diff(t, "kept image pin", refLines(jobNode(t, nodes, "default/1")["external_references"]), []string{"image|golang:1.23|range|<null>|false"})
	diff(t, "parallel mapping", stepLines(nodes, "branches/release/*/0"), []string{install, "script|make test"})
	diff(t, "aliased command", stepLines(nodes, "branches/release/*/1"), []string{install, `script|claude -p "review $BITBUCKET_BRANCH"`})
	diff(t, "no image", jobNode(t, nodes, "branches/release/*/1")["image"], nil)
	diff(t, "pattern", jobNode(t, nodes, "branches/release/*/1")["pattern"], "release/*")
}

// A service container is code from outside the repository beside the step: each
// service of a step is a reference with the image of its definition. A service
// whose image the file does not name keeps an Unknown target, and one that no
// step uses is no reference.
func TestServices(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "services")
	nodes := renderNodes(out)
	diff(t, "references", refLines(jobNode(t, nodes, "default/0")["external_references"]), []string{
		"image|node:20.11.1|exact_version|<null>|false",
		"service|postgres:16.2.0|exact_version|<null>|false",
		"service|registry.example.com/acme/cache@" + digestA + "|digest|<null>|false",
		"service|<unknown>|<unknown>|<null>|false",
		"service|acme/search:$SEARCH_TAG|<unknown>|<null>|false",
	})
	diff(t, "step without services", refLines(jobNode(t, nodes, "default/1")["external_references"]), []string{
		"image|node:20.11.1|exact_version|<null>|false",
	})

	settings, unparsed := map[string]any{"$unknown": "ci_settings_not_in_file"}, map[string]any{"$unknown": "input_unparsed"}
	for _, tc := range []struct {
		name, definitions, services string
		// want are the name and the target of each service reference.
		want []any
	}{
		{"absent", "{}", "", []any{}},
		{"empty list", "{}", "[]", []any{}},
		{"built in", "{}", "[docker]", []any{"docker", settings}},
		{"not defined", "{db: {image: 'postgres:16'}}", "[other]", []any{"other", settings}},
		{"definitions no mapping", "[db]", "[db]", []any{"db", settings}},
		{"empty image", "{db: {image: }}", "[db]", []any{"db", settings}},
		{"image no name", "{db: {image: {username: x}}}", "[db]", []any{"db", unparsed}},
		{"image a list", "{db: {image: [a]}}", "[db]", []any{"db", unparsed}},
		{"services a scalar", "{db: {image: 'postgres:16'}}", "db", []any{unparsed, unparsed}},
		{"item a mapping", "{db: {image: 'postgres:16'}}", "[{db: x}, db]", []any{unparsed, unparsed, "db", "postgres:16"}},
		{"item null", "{db: {image: 'postgres:16'}}", "[null]", []any{unparsed, unparsed}},
	} {
		out, _ := parseData([]byte("definitions:\n  services: " + tc.definitions + "\npipelines:\n  default:\n    - step:\n        services: " + tc.services + "\n        script: [make]\n"))
		if len(out.Nodes) == 0 {
			t.Errorf("%s: no nodes, diagnostics %v", tc.name, out.Diagnostics)
			continue
		}
		got := []any{}
		refs, _ := jobNode(t, renderNodes(out), "default/0")["external_references"].([]any)
		for _, r := range refs {
			m, _ := r.(map[string]any)
			diff(t, tc.name+": kind", m["kind"], "service")
			got = append(got, m["name"], m["target"])
		}
		diff(t, tc.name, got, tc.want)
	}
}

// A job is at its step: key and a script item at its own text, as written. So
// a step used through an alias has the line of its use and its script items
// the lines of the anchor; an item that is an alias as a whole has both there.
func TestAliasPositions(t *testing.T) {
	t.Parallel()
	out, _ := parseData([]byte(`definitions:
  steps:
    - step: &build
        script:
          - make build
    - &whole
      step:
        script: [make whole]
pipelines:
  default:
    - step: *build
    - step:
        <<: *build
        name: Merged
    - *whole
`))
	got := []string{}
	for _, n := range renderNodes(out)[1:] {
		at, _ := n["position"].(map[string]any)
		got = append(got, fmt.Sprintf("%v %v:%v", n["kind"], at["line"], at["column"]))
	}
	diff(t, "positions", got, []string{
		"ci_job 11:7", "ci_step 5:13",
		"ci_job 12:7", "ci_step 5:13",
		"ci_job 7:7", "ci_step 8:18",
	})
}

// Windows line endings and a byte order mark change neither the model nor a
// position. Of several documents the first is the pipeline and a warning
// names the rest; a second document that does not parse is no failure.
func TestTextForms(t *testing.T) {
	t.Parallel()
	const file = "image: node:20.11.1\npipelines:\n  default:\n    - step:\n        oidc: true\n        script:\n          - make build\n          - |\n            make test\n            make lint\n"
	plain, _ := parseData([]byte(file))
	diff(t, "steps", stepLines(renderNodes(plain), "default/0"), []string{"script|make build", "script|make test\nmake lint\n"})
	want := string(goldenJSON(t, plain))
	for name, data := range map[string]string{
		"windows line endings": strings.ReplaceAll(file, "\n", "\r\n"),
		"byte order mark":      "\xEF\xBB\xBF" + file,
		"both":                 "\xEF\xBB\xBF" + strings.ReplaceAll(file, "\n", "\r\n"),
	} {
		out, _ := parseData([]byte(data))
		diff(t, name, string(goldenJSON(t, out)), want)
	}
	for name, second := range map[string]string{
		"second document":           "pipelines:\n  default:\n    - step:\n        script: [LEAKED]\n",
		"malformed second document": "pipelines: [LEAKED\n",
	} {
		out, _ := parseData([]byte(file + "---\n" + second))
		if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeYAMLMultiDocument || out.Diagnostics[0].Class != parse.ClassWarning {
			t.Errorf("%s: diagnostics = %+v, want one %s warning", name, out.Diagnostics, parse.CodeYAMLMultiDocument)
		}
		out.Diagnostics = nil
		diff(t, name, string(goldenJSON(t, out)), want)
	}
}

// Each job and each step comes from a YAML value of its own, counted after
// alias expansion, so the YAML node limit keeps one file below the model-node
// limit of a unit: the parser needs no limit of its own.
func TestNodesStayBelowTheModelLimit(t *testing.T) {
	t.Parallel()
	if parse.MaxYAMLNodes+1 >= parse.MaxModelNodes {
		t.Fatalf("a file of %d YAML nodes can exceed %d model nodes", parse.MaxYAMLNodes, parse.MaxModelNodes)
	}
	fanOut := func(jobs int) parse.Produced {
		out, _ := parseData([]byte("x: &s {script: [" + strings.TrimSuffix(strings.Repeat("a,", 1000), ",") + "]}\npipelines:\n  default:\n" +
			strings.Repeat("    - step: *s\n", jobs/2) + strings.Repeat("    - step: {<<: *s}\n", jobs-jobs/2)))
		return out
	}
	diff(t, "nodes within the limit", len(fanOut(90).Nodes), 1+90*1001)
	out := fanOut(110)
	diff(t, "nodes beyond the limit", len(out.Nodes), 0)
	diff(t, "unparsed beyond the limit", out.Unparsed, unparsedKinds())
	if len(out.Diagnostics) != 1 || out.Diagnostics[0].Limit != parse.LimitYAMLNodes {
		t.Errorf("diagnostics = %+v, want one of limit %s", out.Diagnostics, parse.LimitYAMLNodes)
	}
}

// Criterion 2 and the security test: an imported pipeline and a pipe live
// outside the unit. Each is recorded as unresolved, whatever its name looks
// like, and the parser never asks the unit reader for a file.
func TestUnresolvedReferencesOpenNothing(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "unresolved")
	diff(t, "files opened", len(opened), 0)
	nodes := renderNodes(out)
	p := pipelineNode(t, nodes)
	diff(t, "imports", refLines(p["external_references"]), []string{
		"import|shared-pipelines:main:build|none|<null>|false",
		"import|shared-pipelines:0123456789abcdef0123456789abcdef01234567:build|<unknown>|<null>|false",
		"import|../unresolved:main:points-at-itself|none|<null>|false",
		"import|/etc/shared-pipelines:main:build|none|<null>|false",
		"import|$SHARED_REPOSITORY:main:build|<unknown>|<null>|false",
	})
	// An imported pipeline has no job in the file: the model is incomplete.
	diff(t, "pipeline complete", p["model_complete"], false)
	diff(t, "pipelines", p["pipelines"], []any{
		"default", "custom/shared", "custom/commit-like", "custom/points-at-itself", "custom/absolute", "custom/variable",
	})
	diff(t, "jobs", jobIDs(nodes), []string{"default/0"})
	diff(t, "pipes", refLines(jobNode(t, nodes, "default/0")["external_references"]), []string{
		"pipe|acme/unpinned-pipe|none|<null>|false",
		"pipe|acme/moving-pipe:latest|none|latest|false",
		"pipe|acme/branch-pipe:main|<unknown>|main|false",
		"pipe|../../outside-the-unit:1.0.0|exact_version|1.0.0|false",
		"pipe|docker://registry.example.com/acme/tool:$TOOL_TAG|<unknown>|<null>|false",
	})
	if strings.Contains(string(goldenJSON(t, out)), "LEAKED") {
		t.Error("content served by the unit reader reached the model")
	}
}

// The package cannot open a file, start a process or connect: its non-test
// files import no package that does.
func TestPackageOpensNothing(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files found: %v", err)
	}
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		checked++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if slices.Contains([]string{"os", "io/fs", "io/ioutil", "embed", "path/filepath", "syscall", "unsafe", "plugin"}, p) ||
				p == "net" || strings.HasPrefix(p, "net/") || strings.HasPrefix(p, "os/") {
				t.Errorf("%s imports %s", file, p)
			}
		}
	}
	if checked < 2 {
		t.Errorf("%d non-test files checked", checked)
	}
}

func aliasBomb() string {
	var b strings.Builder
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 9; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i-1), 10), ", "))
	}
	b.WriteString("pipelines:\n  default:\n    - step:\n        script: *a8\n")
	return b.String()
}

// longAliases names one string of about 1 MiB and repeats it through 999
// aliases: within every limit of the YAML parser, but a thousand times the
// text of the file once each use becomes its own step.
func longAliases() string {
	var b strings.Builder
	b.WriteString("x: &a \"" + strings.Repeat("echo value ", (1<<20-64)/11) + "\"\npipelines:\n  default:\n    - step:\n        script:\n")
	for range 999 {
		b.WriteString("          - *a\n")
	}
	return b.String()
}

func unparsedKinds() []parse.Unparsed {
	return []parse.Unparsed{{Unit: testUnit, Path: entryFile, Kinds: []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}}}
}

// Criterion 3: a YAML bomb and a 6 MB file are refused with a diagnostic
// and without nodes, inside the memory bound of NFR-0.16 (300 MB resident).
// The test bounds everything allocated during one parse, which is an upper
// bound of the heap the parse adds at any moment; TestBombsResidentMemory
// measures the resident memory of the set. NFR-0.16 sets no time
// limit; the work of a parse is bounded without a clock by the text budget
// (the aliased long string), and the wall time by the caller's budget.
func TestBombs(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
	const maxAlloc = 64 << 20
	step := "    - step:\n        script: [echo value]\n"
	for _, tc := range []struct {
		name, data string
		code       parse.Code
		limits     []parse.Limit
	}{
		{name: "six megabytes", data: "pipelines:\n  default:\n" + strings.Repeat(step, (6<<20)/len(step)+1), code: parse.CodeFileTooLarge, limits: []parse.Limit{""}},
		{name: "alias bomb", data: aliasBomb(), code: parse.CodeParseLimitExceeded, limits: []parse.Limit{parse.LimitYAMLAliases, parse.LimitYAMLNodes}},
		{name: "nesting", data: "pipelines: " + strings.Repeat("[", 200) + strings.Repeat("]", 200) + "\n", code: parse.CodeParseLimitExceeded, limits: []parse.Limit{parse.LimitDepth}},
		{name: "aliased long string", data: longAliases(), code: parse.CodeParseLimitExceeded, limits: []parse.Limit{LimitText}},
	} {
		t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // measures the allocation of the process
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			out, opened := parseData([]byte(tc.data))
			runtime.ReadMemStats(&after)
			got := after.TotalAlloc - before.TotalAlloc
			t.Logf("allocated %d KiB during the parse", got>>10)
			if got > maxAlloc {
				t.Errorf("allocated %d bytes, more than %d", got, maxAlloc)
			}
			if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || !slices.Contains(tc.limits, out.Diagnostics[0].Limit) {
				t.Fatalf("diagnostics = %+v, want one %s (limit of %q)", out.Diagnostics, tc.code, tc.limits)
			}
			d := out.Diagnostics[0]
			if d.Class == parse.ClassInfo || d.Path != entryFile || strings.Contains(d.Message, "value") {
				t.Errorf("diagnostic %+v: wrong class or path, or the input is quoted", d)
			}
			diff(t, "nodes", len(out.Nodes), 0)
			diff(t, "unparsed", out.Unparsed, unparsedKinds())
			diff(t, "files opened", len(opened), 0)
		})
	}
}

// A file that fails to parse gives a diagnostic, no node and the record that
// its kinds are not assessed; the diagnostic never quotes the input.
func TestParseFailureFailsClosed(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	valid := "pipelines:\n  default:\n    - step:\n        script: [echo]\n"
	for _, tc := range []struct {
		name, data string
		ctx        context.Context //nolint:containedctx // table of contexts under test
		code       parse.Code
	}{
		{name: "syntax", data: "pipelines:\n  default: [SENSITIVE_MARKER\nother: x\n", code: parse.CodeParseError},
		{name: "list at the top", data: "- SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "scalar at the top", data: "SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "pipelines is a scalar", data: "pipelines: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "section is a list", data: "pipelines:\n  branches: [SENSITIVE_MARKER]\n", code: parse.CodeParseError},
		{name: "unknown section is a list", data: "pipelines:\n  SENSITIVE_MARKER: [{step: {script: [echo]}}]\n", code: parse.CodeParseError},
		{name: "pipeline is a scalar", data: "pipelines:\n  default: SENSITIVE_MARKER\n", code: parse.CodeParseError},
		{name: "pipeline is a mapping", data: "pipelines:\n  default: {SENSITIVE_MARKER: 1}\n", code: parse.CodeParseError},
		{name: "item is a scalar", data: "pipelines:\n  default: [SENSITIVE_MARKER]\n", code: parse.CodeParseError},
		{name: "item of no known kind", data: "pipelines:\n  default: [{SENSITIVE_MARKER: 1}]\n", code: parse.CodeParseError},
		{name: "step is a scalar", data: "pipelines:\n  default: [{step: SENSITIVE_MARKER}]\n", code: parse.CodeParseError},
		{name: "parallel is a scalar", data: "pipelines:\n  default: [{parallel: SENSITIVE_MARKER}]\n", code: parse.CodeParseError},
		{name: "stage without steps", data: "pipelines:\n  default: [{stage: {name: SENSITIVE_MARKER}}]\n", code: parse.CodeParseError},
		{name: "cancelled", data: valid, ctx: cancelled, code: parse.CodeParseTimeout},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		out := Parse(ctx, Input{Unit: testUnit, Path: entryFile, Data: []byte(tc.data)})
		diff(t, tc.name+": nodes", len(out.Nodes), 0)
		diff(t, tc.name+": unparsed", out.Unparsed, unparsedKinds())
		if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != tc.code || out.Diagnostics[0].Class != parse.ClassError {
			t.Errorf("%s: diagnostics = %+v, want one %s of class error", tc.name, out.Diagnostics, tc.code)
			continue
		}
		d := out.Diagnostics[0]
		if d.Unit != testUnit || d.Path != entryFile || strings.Contains(d.Message, "SENSITIVE_MARKER") {
			t.Errorf("%s: diagnostic %+v: wrong location or the input is quoted", tc.name, d)
		}
	}

	// An empty file and a file without pipelines are a pipeline node without
	// jobs whose triggers are Unknown, not a failure and not a trusted run.
	for _, data := range []string{"", "image: node:20.11.1\n", "pipelines: {}\n"} {
		out, _ := parseData([]byte(data))
		diff(t, "no pipelines: nodes, diagnostics, unparsed", []int{len(out.Nodes), len(out.Diagnostics), len(out.Unparsed)}, []int{1, 0, 0})
		diff(t, "no pipelines: triggers", text(pipelineNode(t, renderNodes(out))["triggers"]), "<unknown>")
	}

	// What the parser does not understand inside a step is Unknown, and a
	// section it does not know has an Unknown trust: never a trusted default.
	out, _ := parseData([]byte("pipelines:\n  bookmarks:\n    release:\n      - step:\n          oidc: maybe\n          image: [a, b]\n          script:\n            - {not-a-pipe: x}\n            - [nested]\n"))
	nodes := renderNodes(out)
	job := jobNode(t, nodes, "bookmarks/release/0")
	diff(t, "unknown section", triggerLines(job["triggers"]), []string{"bookmarks=<unknown>"})
	diff(t, "oidc that is no boolean", text(job["oidc"]), "<unknown>")
	diff(t, "image that is a list", text(job["image"]), "<unknown>")
	diff(t, "items that are no command", stepLines(nodes, "bookmarks/release/0"), []string{"script|<unknown>", "script|<unknown>"})
}

// A value that looks like a credential is redacted in the model.
func TestSecretsAreRedacted(t *testing.T) {
	t.Parallel()
	// The value is assembled so that no credential-shaped literal is in the source.
	token := "glpat-" + strings.Repeat("aB3dE6gH", 3)[:20]
	out, _ := parseData([]byte("pipelines:\n  default:\n    - step:\n        script:\n          - curl --header \"PRIVATE-TOKEN: " + token +
		"\" https://bitbucket.example.com/api\n          - pipe: acme/deploy-pipe:1.4.2\n            variables:\n              DEPLOY_TOKEN: " + token + "\n"))
	if got := string(goldenJSON(t, out)); strings.Contains(got, token) {
		t.Errorf("the model holds the credential:\n%s", got)
	}
	diff(t, "nodes", len(out.Nodes), 4)
}

// A credential used as the name of a variable is redacted as well: the name
// of a custom-pipeline variable and the key of a pipe variable. Two such
// names stay two members.
func TestSecretNamesAreRedacted(t *testing.T) {
	t.Parallel()
	token := "glpat-" + strings.Repeat("aB3dE6gH", 3)[:20]
	other := "glpat-" + strings.Repeat("Zy9Xw8Vu", 3)[:20]
	out, _ := parseData([]byte("pipelines:\n  custom:\n    release:\n      - variables:\n          - name: " + token +
		"\n          - name: " + other + "\n          - name: CHANNEL\n      - step:\n          script:\n            - pipe: acme/deploy-pipe:1.4.2\n              variables:\n                " +
		token + ": x\n                " + other + ": y\n"))
	got := string(goldenJSON(t, out))
	if strings.Contains(got, token) || strings.Contains(got, other) {
		t.Errorf("the model holds the credential:\n%s", got)
	}
	nodes := renderNodes(out)
	vars, _ := jobNode(t, nodes, "custom/release/0")["reachable_variables"].(map[string]any)
	env, _ := vars["env"].(map[string]any)
	diff(t, "variables", len(env), 3)
	diff(t, "CHANNEL", env["CHANNEL"], map[string]any{"$unknown": "ci_value_set_at_start"})
	for _, n := range nodesOfKind(nodes, model.KindCIStep) {
		pv, _ := n["pipe_variables"].(map[string]any)
		diff(t, "pipe variables", len(pv), 2)
	}
}

// Variables the parser does not understand leave the variables of the
// pipeline Unknown, never an empty map that reads as "no variables".
func TestMalformedVariablesAreUnknown(t *testing.T) {
	t.Parallel()
	for name, vars := range map[string]string{
		"mapping":        "{name: VERSION}",
		"scalar":         "VERSION",
		"item no map":    "[VERSION]",
		"item no name":   "[{default: x}]",
		"name no scalar": "[{name: [VERSION]}]",
		"one of two bad": "[{name: VERSION}, 3]",
	} {
		out, _ := parseData([]byte("pipelines:\n  custom:\n    release:\n      - variables: " + vars + "\n      - step:\n          script: [echo]\n"))
		if len(out.Nodes) == 0 {
			t.Errorf("%s: no nodes, diagnostics %v", name, out.Diagnostics)
			continue
		}
		v, _ := jobNode(t, renderNodes(out), "custom/release/0")["reachable_variables"].(map[string]any)
		diff(t, name, v["env"], map[string]any{"$unknown": "input_unparsed"})
	}
}

// stageStep is a step of a stage: the attributes of both, and what the step
// leaves to its stage.
func stageStep(stage, step string) string {
	return "pipelines:\n  default:\n    - stage: {" + stage + ", steps: [{step: {" + step + "script: [make]}}]}\n"
}

// The stage, deployment, trigger and runs-on of a step are kept as written.
// A step without a deployment has the one of its stage, and a form the parser
// does not understand is Unknown, never the null of an absent key.
func TestStepAttributes(t *testing.T) {
	t.Parallel()
	unknown := map[string]any{"$unknown": "input_unparsed"}
	for _, tc := range []struct {
		name, stage, step string
		// want are stage, deployment, step_trigger and runs_on.
		want []any
	}{
		{"absent", "name: Release", "", []any{"Release", nil, nil, nil}},
		{"stage without a name", "deployment: staging", "", []any{nil, "staging", nil, nil}},
		{"own deployment first", "name: Release, deployment: staging", "deployment: production, ", []any{"Release", "production", nil, nil}},
		{"empty deployment", "name: Release, deployment: staging", "deployment: , ", []any{"Release", "staging", nil, nil}},
		{"manual trigger", "name: Release", "trigger: manual, ", []any{"Release", nil, "manual", nil}},
		{"one runner label", "name: Release", "runs-on: self.hosted, ", []any{"Release", nil, nil, "self.hosted"}},
		{"runner labels", "name: Release", "runs-on: [self.hosted, linux], ", []any{"Release", nil, nil, []any{"self.hosted", "linux"}}},
		{"label no scalar", "name: Release", "runs-on: [self.hosted, null], ", []any{"Release", nil, nil, []any{"self.hosted", nil}}},
		{"lists", "name: [Release], deployment: [staging]", "trigger: [manual], ", []any{unknown, unknown, unknown, nil}},
		{"mappings", "name: {a: b}", "deployment: {a: b}, trigger: {a: b}, ", []any{unknown, unknown, unknown, nil}},
	} {
		out, _ := parseData([]byte(stageStep(tc.stage, tc.step)))
		if len(out.Nodes) == 0 {
			t.Errorf("%s: no nodes, diagnostics %v", tc.name, out.Diagnostics)
			continue
		}
		job := jobNode(t, renderNodes(out), "default/0")
		diff(t, tc.name, []any{job["stage"], job["deployment"], job["step_trigger"], job["runs_on"]}, tc.want)
	}
}

// A string or a key reached through many aliases passes the secret detector
// once: the detector takes seconds for a megabyte of some texts, so a check
// per use would multiply that. Every use still has the redacted value.
func TestAliasedTextIsCheckedOnce(t *testing.T) {
	t.Parallel()
	token := "glpat-" + strings.Repeat("aB3dE6gH", 3)[:20]
	data := "x: &line \"echo " + token + "\"\ny: &vars {" + token + ": plain}\npipelines:\n  default:\n    - step:\n        script:\n" +
		strings.Repeat("          - *line\n          - {pipe: 'acme/deploy-pipe:1.4.2', variables: *vars}\n", 50)
	calls := map[string]int{}
	out := parseWith(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(data)}, func(s, key string, at model.Loc) model.Value {
		calls[s]++
		return model.NewString(s, key, at)
	})
	diff(t, "nodes", len(out.Nodes), 102)
	diff(t, "checks of the aliased line", calls["echo "+token], 1)
	diff(t, "checks of the aliased key", calls[token], 1)
	diff(t, "checks of the aliased value", calls["plain"], 1)
	if got := string(goldenJSON(t, out)); strings.Contains(got, token) || strings.Count(got, `\u003csecret:`) != 100 {
		t.Errorf("the model holds the credential, or a use of it is lost:\n%s", got)
	}
}

// The wall-time budget of the caller ends the parse between two strings of
// one step, not only between two script items.
func TestBudgetEndsBetweenStrings(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	data := "pipelines:\n  default:\n    - step:\n        script:\n          - pipe: acme/deploy-pipe:1.4.2\n            variables: {A: first, B: second, C: third}\n"
	var after []string
	out := parseWith(ctx, Input{Unit: testUnit, Path: entryFile, Data: []byte(data)}, func(s, key string, at model.Loc) model.Value {
		if ctx.Err() != nil {
			after = append(after, s)
		}
		if s == "first" {
			cancel()
		}
		return model.NewString(s, key, at)
	})
	diff(t, "strings checked after the budget ended", len(after), 0)
	diff(t, "nodes", len(out.Nodes), 0)
	diff(t, "unparsed", out.Unparsed, unparsedKinds())
	if len(out.Diagnostics) != 1 || out.Diagnostics[0].Code != parse.CodeParseTimeout {
		t.Errorf("diagnostics = %+v, want one %s", out.Diagnostics, parse.CodeParseTimeout)
	}
}

// Criterion 4: no input crashes the parser, a failed parse has no nodes, a
// parsed file starts with its ci_pipeline node, and no file is asked for.
//
// Run it with -fuzzminimizetime 200x, as the nightly job does. By default Go
// spends up to a minute shrinking each new input, and the log then shows long
// stretches of 0 execs/sec that are not a slow parse.
func FuzzBitbucketCI(f *testing.F) {
	seeds, err := filepath.Glob(filepath.Join(goldenDir, "*", entryFile))
	if err != nil || len(seeds) < 3 {
		f.Fatalf("seeds: %d found, %v", len(seeds), err)
	}
	for _, seed := range seeds {
		data, err := os.ReadFile(seed)
		if err != nil {
			f.Fatalf("seed: %v", err)
		}
		f.Add(data)
	}
	f.Add([]byte(aliasBomb()))
	f.Add([]byte("image: {name: a, aws: {oidc-role: r}}\npipelines:\n  custom: {a: {import: 'r:b:p'}, b: [{variables: [{name: V}, 3]}, {stage: {steps: [{step: &s {oidc: true, script: [{pipe: 'docker://a@sha256:0'}, 3, [x]]}}]}}, {parallel: {steps: [{step: {<<: *s, image: 'a:1.2'}}]}}]}\n  default: [{step: *s}]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, opened := parseData(data)
		if len(opened) != 0 {
			t.Fatalf("asked the unit for %q", opened)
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
