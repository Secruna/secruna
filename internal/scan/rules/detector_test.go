// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/secruna/secruna/internal/scan/model"
)

// echoDetector is a trivial test-only detector: one hit per
// mcp_server node, at the node's file, with the node's name as evidence. Its
// only parameter is mode, a string. Its output follows §4.8 (hits in
// CompareHits order); TestEchoDetectorHarness runs it through dettest.
type echoDetector struct{}

// EchoDetector exposes the trivial test detector to the external test
// package, which can import dettest without an import cycle.
type EchoDetector = echoDetector

func (echoDetector) Name() string    { return "echo" }
func (echoDetector) Version() int    { return 1 }
func (echoDetector) Kinds() []string { return []string{"mcp_server"} }

func (echoDetector) CheckParams(params map[string]any, _ DataLists) error {
	for key, v := range params {
		if _, ok := v.(string); key != "mode" || !ok {
			return errors.New("echo: unknown or invalid parameter")
		}
	}
	return nil
}

func (echoDetector) Detect(_ context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	for i, n := range in.Nodes.Nodes() {
		if n.Kind != "mcp_server" {
			continue
		}
		name, _ := n.Root().Get("name")
		out.Hits = append(out.Hits, DetectHit{
			Subject:  i,
			Location: Location{Path: n.File, Line: 1},
			Evidence: map[string]model.Value{"name": name},
		})
	}
	slices.SortFunc(out.Hits, CompareHits)
	return out, nil
}

// faultDetector fails in one of three ways: panic, sleep (3 s on the fake
// clock, longer than the 2 s deadline) or error.
type faultDetector struct{ mode string }

func (faultDetector) Name() string                                { return "fault" }
func (faultDetector) Version() int                                { return 1 }
func (faultDetector) Kinds() []string                             { return []string{"mcp_server"} }
func (faultDetector) CheckParams(map[string]any, DataLists) error { return nil }

func (d faultDetector) Detect(_ context.Context, _ DetectInput) (DetectOutput, error) {
	hit := DetectOutput{Hits: []DetectHit{{Location: Location{Path: "partial"}}}}
	switch d.mode {
	case "panic":
		panic("detector bug")
	case "sleep":
		time.Sleep(3 * time.Second) // simulated time inside synctest.Test
		return hit, nil             // too late: the runner has given up
	}
	return hit, errors.New("detector failed")
}

// diff returns "" when want and got are deeply equal, else both values.
func diff(want, got any) string {
	if reflect.DeepEqual(want, got) {
		return ""
	}
	return fmt.Sprintf("want %+v\n got %+v", want, got)
}

func mcpNode(file, name string) model.Node {
	return model.Node{Kind: "mcp_server", Unit: "u1", File: file, Fields: []model.Member{
		{Key: "name", Value: model.NewString(name, "name", model.Loc{})},
	}}
}

func detectUnit(nodes ...model.Node) DetectUnit {
	return DetectUnit{ID: "u1", Nodes: model.NewIndex(nodes...)}
}

func detectors(t *testing.T, ds ...Detector) Detectors {
	t.Helper()
	set, err := NewDetectors(ds...)
	if err != nil {
		t.Fatalf("NewDetectors: %v", err)
	}
	return set
}

func detectorPlans(t *testing.T, set Detectors, idBody ...string) []*Plan {
	t.Helper()
	plans, err := LoadPlans(ruleSet(idBody...), set.Registry(DataLists{}))
	if err != nil {
		t.Fatalf("LoadPlans: %v", err)
	}
	return plans
}

func hitRules(out DetectorOutput) []string {
	var got []string
	for _, h := range out.Hits {
		got = append(got, h.Rule+" "+h.Location.Path)
	}
	return got
}

// TestDetectorFaultIsolation: a detector that panics, one that sleeps past
// the deadline and one that returns an error each produce the diagnostic
// detector_error and a not_assessed record for its rule and unit, keep none
// of its hits, and the next rule still runs (scan-engine §4.8).
func TestDetectorFaultIsolation(t *testing.T) {
	for _, mode := range []string{"panic", "sleep", "error"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(3 * time.Second) // let abandoned detectors finish in simulated time
				set := detectors(t, echoDetector{}, faultDetector{mode: mode})
				plans := detectorPlans(t, set,
					"SCN-501", "match: {detector: fault}",
					"SCN-502", "match: {detector: echo, params: {mode: strict}}",
					"SCN-503", "match: {detector: fault}")
				runner := DetectorRunner{Detectors: set}
				out := runner.RunUnit(context.Background(), plans, detectUnit(mcpNode("a.json", "a"), mcpNode("b.json", "b")))

				wantDiag := []Diagnostic{
					{Code: "detector_error", Rule: "SCN-501", Unit: "u1"},
					{Code: "detector_error", Rule: "SCN-503", Unit: "u1"},
				}
				if d := diff(wantDiag, out.Diagnostics); d != "" {
					t.Errorf("diagnostics (want, got):\n%s", d)
				}
				wantNA := []Record{
					{Rule: "SCN-501", Unit: "u1", Reason: "detector_error"},
					{Rule: "SCN-503", Unit: "u1", Reason: "detector_error"},
				}
				if d := diff(wantNA, out.NotAssessed); d != "" {
					t.Errorf("not_assessed (want, got):\n%s", d)
				}
				if d := diff([]string{"SCN-502 a.json", "SCN-502 b.json"}, hitRules(out)); d != "" {
					t.Errorf("hits (want, got):\n%s", d)
				}
			})
		})
	}
}

// TestDetectorRunnerCancelled: a cancelled run makes a detector rule
// rule_skipped, not a detector_error and never a no-match.
func TestDetectorRunnerCancelled(t *testing.T) {
	set := detectors(t, echoDetector{})
	plans := detectorPlans(t, set, "SCN-501", "match: {detector: echo}")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := DetectorRunner{Detectors: set}.RunUnit(ctx, plans, detectUnit(mcpNode("a.json", "a")))
	want := DetectorOutput{NotAssessed: []Record{{Rule: "SCN-501", Unit: "u1", Reason: "rule_skipped"}}}
	if d := diff(want, out); d != "" {
		t.Errorf("(want, got):\n%s", d)
	}
}

// TestDetectorRunnerUnparsedKind: a file of a kind the detector reads that
// failed to parse is input_unparsed beside the hits, so the rule is never
// no-match for want of input.
func TestDetectorRunnerUnparsedKind(t *testing.T) {
	set := detectors(t, echoDetector{})
	plans := detectorPlans(t, set, "SCN-501", "match: {detector: echo}")
	u := detectUnit()
	u.Unparsed = []UnparsedFile{{Path: "z.json", Kinds: []string{"mcp_server"}}, {Path: "y.json", Kinds: []string{"hook"}}}
	out := DetectorRunner{Detectors: set}.RunUnit(context.Background(), plans, u)
	want := DetectorOutput{NotAssessed: []Record{{Rule: "SCN-501", Unit: "u1", Path: "z.json", Reason: "input_unparsed"}}}
	if d := diff(want, out); d != "" {
		t.Errorf("(want, got):\n%s", d)
	}
}

// TestDetectorParamsAtLoad: a rule naming an unregistered detector, or
// passing a parameter the detector does not know, is rejected at load with
// the detector_params check; a known detector with valid params loads.
func TestDetectorParamsAtLoad(t *testing.T) {
	set := detectors(t, echoDetector{})
	cases := []struct {
		name, body string
		wantErr    bool
	}{
		{"unregistered", "match: {detector: missing}", true},
		{"unknown param", "match: {detector: echo, params: {mode: strict, extra: 1}}", true},
		{"invalid param", "match: {detector: echo, params: {mode: 1}}", true},
		{"valid", "match: {detector: echo, params: {mode: strict}}", false},
		{"no params", "match: {detector: echo}", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plans, err := LoadPlans(ruleSet("SCN-501", tc.body), set.Registry(DataLists{}))
			if !tc.wantErr {
				if err != nil || len(plans) != 1 {
					t.Fatalf("LoadPlans: %v", err)
				}
				return
			}
			got := validationErrors(err)
			if plans != nil || len(got) != 1 || got[0].Check != CheckDetector {
				t.Fatalf("LoadPlans = %d plans, %v; want one %s error", len(plans), err, CheckDetector)
			}
		})
	}
}

// panicParams panics in CheckParams.
type panicParams struct{ echoDetector }

func (panicParams) CheckParams(map[string]any, DataLists) error { panic("bug") }

// TestDetectorRegistry: the table refuses an empty or duplicate name; a
// CheckParams that panics rejects the rule instead of crashing the load.
func TestDetectorRegistry(t *testing.T) {
	for _, ds := range [][]Detector{{echoDetector{}, echoDetector{}}, {nil}} {
		if _, err := NewDetectors(ds...); err == nil {
			t.Errorf("NewDetectors(%d detectors) accepted a bad table", len(ds))
		}
	}
	if d := diff([]string{"azure_agent_exposure", "azure_bypass", "azure_job_token", "azure_logging_commands", "azure_secret_exposure", "azure_unpinned", "azure_untrusted_fetch", "azure_untrusted_text", "bitbucket_bypass", "bitbucket_oidc", "bitbucket_secret_exposure", "bitbucket_unpinned", "bitbucket_untrusted_fetch", "bitbucket_untrusted_text", "circleci_bypass", "circleci_oidc", "circleci_secret_exposure", "circleci_unpinned", "circleci_untrusted_fetch", "circleci_untrusted_text", "client_version_advisory", "config_changed", "feed_match", "gha_agent_exposure", "gha_secret_exposure", "gha_untrusted_checkout", "gha_untrusted_interpolation", "gitlab_agent_bypass", "gitlab_agent_exposure", "gitlab_agent_unpinned", "gitlab_id_token", "gitlab_secret_exposure", "gitlab_untrusted_fetch", "gitlab_untrusted_text", "lock_drift", "mcp_shadowing", "mcp_tool_text"}, BuiltinDetectors().Names()); d != "" {
		t.Errorf("BuiltinDetectors (want, got):\n%s", d)
	}
	if _, err := NewDetectors(builtinDetectors()...); err != nil {
		t.Errorf("the built-in detectors are not a valid table: %v", err)
	}
	if d := diff(BuiltinListNames(), BuiltinRegistry().Lists); d != "" {
		t.Errorf("BuiltinRegistry lists (want, got):\n%s", d)
	}
	if d := diff(BuiltinDetectors().Names(), slices.Sorted(maps.Keys(BuiltinRegistry().Detectors))); d != "" {
		t.Errorf("BuiltinRegistry detectors (want, got):\n%s", d)
	}
	set := detectors(t, panicParams{})
	_, err := LoadPlans(ruleSet("SCN-501", "match: {detector: echo}"), set.Registry(DataLists{}))
	if got := validationErrors(err); len(got) != 1 || got[0].Check != CheckDetector {
		t.Errorf("LoadPlans with a panicking CheckParams: %v", err)
	}
	lists := NewDataLists(map[string][]string{"b": {"x"}, "a": {"y"}})
	if d := diff([]string{"a", "b"}, set.Registry(lists).Lists); d != "" {
		t.Errorf("Registry lists (want, got):\n%s", d)
	}
}

// TestDetectInputFields: DetectInput carries the expected data fields of
// the current API (the differences from scan-engine §4.8 remain debt),
// and none of them is a function, a channel or an interface through
// which a detector could reach the file system, the clock or the environment.
func TestDetectInputFields(t *testing.T) {
	typ := reflect.TypeFor[DetectInput]()
	var names []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		names = append(names, f.Name+" "+f.Type.String())
		if slices.Contains([]reflect.Kind{reflect.Func, reflect.Chan, reflect.Interface, reflect.UnsafePointer}, f.Type.Kind()) {
			t.Errorf("DetectInput.%s is a %s", f.Name, f.Type.Kind())
		}
	}
	want := []string{
		"UserNodes *model.Index", "Workspace string",
		"Rule rules.RuleRef", "Unit string", "Nodes *model.Index", "Params map[string]interface {}",
		"Lists rules.DataLists", "Config model.Value", "Facts model.Value", "Feed *rules.Feed", "Lock *rules.Lock",
		"ConfigChanged []string",
	}
	if d := diff(want, names); d != "" {
		t.Errorf("DetectInput fields (want, got):\n%s", d)
	}
}

// forbiddenImports are the packages a detect_*.go file may not import: file
// system, environment, processes, network, randomness and unsafe.
func forbiddenImports() []string {
	return []string{
		"os", "os/exec", "os/signal", "io/ioutil", "io/fs", "syscall", "net", "net/http",
		"math/rand", "math/rand/v2", "crypto/rand", "unsafe", "runtime", "plugin",
		"path/filepath", "text/template", "html/template", "archive/zip",
	}
}

// forbiddenUses returns what one detector source file uses that scan-engine
// §4.8 forbids: a forbidden import, the clock (time.Now, Since, Until, Sleep,
// After, Tick, NewTimer, NewTicker, AfterFunc) and a goroutine
// (startsGoroutine).
func forbiddenUses(name string, src []byte) ([]string, error) {
	f, err := parser.ParseFile(gotoken.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var got []string
	timeName := ""
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if slices.Contains(forbiddenImports(), p) || strings.HasPrefix(p, "net/") || strings.HasPrefix(p, "os/") {
			got = append(got, "import "+p)
		}
		if p == "time" {
			timeName = "time"
			if imp.Name != nil {
				timeName = imp.Name.Name
				if timeName == "." {
					got = append(got, "dot import time")
				}
			}
		}
	}
	clock := []string{"Now", "Since", "Until", "Sleep", "After", "Tick", "NewTimer", "NewTicker", "AfterFunc", "LoadLocation", "Local"}
	ast.Inspect(f, func(n ast.Node) bool {
		if what := startsGoroutine(n); what != "" {
			got = append(got, what)
		}
		if n, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := n.X.(*ast.Ident); ok && timeName != "" && id.Name == timeName && slices.Contains(clock, n.Sel.Name) {
				got = append(got, "time."+n.Sel.Name)
			}
		}
		return true
	})
	return got, nil
}

// startsGoroutine names how n starts a goroutine, "" if it does not: a go
// statement, a method or function named Go (sync.WaitGroup, errgroup) or
// context.AfterFunc. The clock rule reports time.AfterFunc.
func startsGoroutine(n ast.Node) string {
	switch n := n.(type) {
	case *ast.GoStmt:
		return "go statement"
	case *ast.SelectorExpr:
		if id, ok := n.X.(*ast.Ident); n.Sel.Name == "Go" || (n.Sel.Name == "AfterFunc" && ok && id.Name == "context") {
			return "goroutine by " + n.Sel.Name
		}
	}
	return ""
}

// TestPackageGoroutines: a detector can call any file of this package, and a
// panic in a goroutine it starts would end the process, because the runner
// can recover only its own. So only the files that load or run rules may
// start one.
func TestPackageGoroutines(t *testing.T) {
	for _, expr := range []string{"wg.Go(f)", "s.group.Go(f)", "context.AfterFunc(ctx, f)"} {
		got, err := forbiddenUses("detect_bad.go", []byte("package rules\nfunc g() { "+expr+" }"))
		if err != nil || len(got) != 1 {
			t.Errorf("forbiddenUses(%s) = %v, %v; want one goroutine", expr, got, err)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if startsGoroutine(n) != "" && !slices.Contains(got, name) {
				got = append(got, name)
			}
			return true
		})
	}
	if d := diff([]string{"detector.go", "load.go", "runner.go"}, got); d != "" {
		t.Errorf("files that start a goroutine (want, got):\n%s", d)
	}
}

// TestDetectFilesForbidUses is the structural rule for detector sources:
// every detect_*.go file of this package passes forbiddenUses, and the rule
// itself catches each forbidden use in a sample.
func TestDetectFilesForbidUses(t *testing.T) {
	bad := `package rules
import (
	"os"
	clk "time"
	"net/url"
	"math/rand/v2"
)
func f() { _ = os.Getenv("X"); _ = clk.Now(); _ = rand.Int(); _ = url.URL{}; go f() }
`
	got, err := forbiddenUses("detect_bad.go", []byte(bad))
	want := []string{"import os", "import net/url", "import math/rand/v2", "time.Now", "go statement"}
	if err != nil || diff(want, got) != "" {
		t.Errorf("forbiddenUses(sample) = %v, %v; want %v", got, err, want)
	}
	good := "package rules\nimport \"time\"\nconst d = 2 * time.Second\n"
	if got, err := forbiddenUses("detect_good.go", []byte(good)); err != nil || len(got) != 0 {
		t.Errorf("forbiddenUses(good) = %v, %v", got, err)
	}

	files, err := filepath.Glob("detect_*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := forbiddenUses(name, src); err != nil || len(got) > 0 {
			t.Errorf("%s: forbidden %v %v", name, got, err)
		}
	}
	if checked == 0 {
		t.Fatal("no production detect_*.go files checked")
	}
	t.Logf("checked %d production detector files", checked)
}

// callbackDetector lets the tests inject faults without a production registry entry.
type callbackDetector struct {
	name string
	echoDetector
	run func(context.Context, DetectInput) (DetectOutput, error)
}

func (d callbackDetector) Name() string {
	if d.name != "" {
		return d.name
	}
	return "callback"
}

func (d callbackDetector) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.run(ctx, in)
}

func TestDetectorProductionDeadline(t *testing.T) {
	if DetectTimeout != 2*time.Second {
		t.Fatalf("DetectTimeout = %v; want 2s", DetectTimeout)
	}
	for _, duration := range []time.Duration{time.Second, 3 * time.Second} {
		t.Run(duration.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(3 * time.Second) // let abandoned detectors finish in simulated time
				d := callbackDetector{run: func(ctx context.Context, in DetectInput) (DetectOutput, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) != 2*time.Second {
						t.Errorf("deadline remaining = %v, present = %v; want 2s, true", time.Until(deadline), ok)
					}
					time.Sleep(duration)
					return echoDetector{}.Detect(ctx, in)
				}}
				set := detectors(t, d, echoDetector{})
				plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}", "SCN-502", "match: {detector: echo}")
				start := time.Now() // synctest's simulated clock, never wall time
				out := (DetectorRunner{Detectors: set}).RunUnit(context.Background(), plans, detectUnit(mcpNode("a.json", "a")))
				wantElapsed := min(duration, 2*time.Second)
				if elapsed := time.Since(start); elapsed != wantElapsed {
					t.Errorf("elapsed = %v; want %v", elapsed, wantElapsed)
				}
				want := DetectorOutput{Hits: []DetectorHit{{Rule: "SCN-502", Unit: "u1", DetectHit: DetectHit{Location: Location{Path: "a.json", Line: 1}, Evidence: map[string]model.Value{"name": model.NewString("a", "name", model.Loc{})}}}}}
				if duration < 2*time.Second {
					first := want.Hits[0]
					first.Rule = "SCN-501"
					want.Hits = append([]DetectorHit{first}, want.Hits...)
				} else {
					want.Diagnostics = []Diagnostic{{Code: DiagDetectorError, Rule: "SCN-501", Unit: "u1"}}
					want.NotAssessed = []Record{{Rule: "SCN-501", Unit: "u1", Reason: DiagDetectorError}}
				}
				if d := diff(want, out); d != "" {
					t.Errorf("result: %s", d)
				}
			})
		})
	}
}

func TestDetectorNodeIsolation(t *testing.T) {
	for _, user := range []bool{false, true} {
		for _, mutation := range []string{"add", "fields", "clients"} {
			t.Run(fmt.Sprintf("user=%v/%s", user, mutation), func(t *testing.T) {
				node := mcpNode("a.json", "a")
				node.AlsoReadBy = []string{"cursor"}
				u := detectUnit(node)
				u.UserNodes = model.NewIndex(node)
				d := callbackDetector{run: func(_ context.Context, in DetectInput) (DetectOutput, error) {
					ix := in.Nodes
					if user {
						ix = in.UserNodes
					}
					switch mutation {
					case "add":
						ix.Add(mcpNode("b.json", "b"))
					case "fields":
						ix.Nodes()[0].Fields[0].Key = "changed"
					case "clients":
						ix.ByKind("mcp_server")[0].AlsoReadBy[0] = "changed"
					}
					return DetectOutput{}, nil
				}}
				observer := callbackDetector{name: "observer", run: func(ctx context.Context, in DetectInput) (DetectOutput, error) {
					for _, ix := range []*model.Index{in.Nodes, in.UserNodes} {
						want := mcpNode("a.json", "a")
						want.AlsoReadBy = []string{"cursor"}
						if d := diff([]model.Node{want}, ix.Nodes()); d != "" {
							t.Errorf("next rule input: %s", d)
						}
					}
					return echoDetector{}.Detect(ctx, in)
				}}
				set := detectors(t, d, observer)
				plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}", "SCN-502", "match: {detector: observer}")
				out := (DetectorRunner{Detectors: set}).RunUnit(context.Background(), plans, u)
				for _, ix := range []*model.Index{u.Nodes, u.UserNodes} {
					want := mcpNode("a.json", "a")
					want.AlsoReadBy = []string{"cursor"}
					if d := diff([]model.Node{want}, ix.Nodes()); d != "" {
						t.Errorf("caller input: %s", d)
					}
				}
				if d := diff([]string{"SCN-502 a.json"}, hitRules(out)); d != "" {
					t.Error(d)
				}
			})
		}
	}
}

func TestForbiddenUsesIndirectAccess(t *testing.T) {
	for _, pkg := range []string{"os/user", "path/filepath", "text/template", "html/template", "archive/zip"} {
		t.Run(pkg, func(t *testing.T) {
			src := "package rules\nimport " + strconv.Quote(pkg)
			if got, err := forbiddenUses("detect_bad.go", []byte(src)); err != nil || len(got) == 0 {
				t.Errorf("forbiddenUses = %v, %v; want rejection", got, err)
			}
		})
	}
	for _, expr := range []string{"clk.LoadLocation", "clk.Local"} {
		src := "package rules\nimport clk \"time\"\nvar x = " + expr
		if got, err := forbiddenUses("detect_bad.go", []byte(src)); err != nil || len(got) == 0 {
			t.Errorf("%s: %v, %v; want rejection", expr, got, err)
		}
	}
	if got, err := forbiddenUses("detect_bad.go", []byte("package rules\nimport . \"time\"\nvar x = Now")); err != nil || len(got) == 0 {
		t.Errorf("dot import: %v, %v; want rejection", got, err)
	}
}

// TestDetectorAbandonedCap: calls of a detector that never returns are
// abandoned at the deadline, at most maxAbandoned at a time. Beyond that the
// detector is not called and its rule is still detector_error and
// not_assessed; other detectors run, and the detector runs again once its
// abandoned calls have returned.
func TestDetectorAbandonedCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		d := callbackDetector{run: func(ctx context.Context, in DetectInput) (DetectOutput, error) {
			calls.Add(1)
			<-release // ignores ctx
			return echoDetector{}.Detect(ctx, in)
		}}
		set := detectors(t, d, echoDetector{})
		plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}", "SCN-502", "match: {detector: echo}")
		run := func() DetectorOutput {
			return DetectorRunner{Detectors: set}.RunUnit(context.Background(), plans, detectUnit(mcpNode("a.json", "a")))
		}
		for i := range maxAbandoned + 2 {
			start := time.Now() // synctest's simulated clock, never wall time
			out := run()
			wantElapsed := DetectTimeout
			if i >= maxAbandoned {
				wantElapsed = 0
			}
			if elapsed := time.Since(start); elapsed != wantElapsed {
				t.Errorf("run %d: elapsed = %v; want %v", i, elapsed, wantElapsed)
			}
			if d := diff([]Diagnostic{{Code: DiagDetectorError, Rule: "SCN-501", Unit: "u1"}}, out.Diagnostics); d != "" {
				t.Errorf("run %d: diagnostics (want, got):\n%s", i, d)
			}
			if d := diff([]Record{{Rule: "SCN-501", Unit: "u1", Reason: DiagDetectorError}}, out.NotAssessed); d != "" {
				t.Errorf("run %d: not_assessed (want, got):\n%s", i, d)
			}
			if d := diff([]string{"SCN-502 a.json"}, hitRules(out)); d != "" {
				t.Errorf("run %d: hits (want, got):\n%s", i, d)
			}
		}
		if got := calls.Load(); got != maxAbandoned {
			t.Errorf("Detect called %d times; want %d", got, maxAbandoned)
		}
		close(release)
		synctest.Wait()
		if d := diff([]string{"SCN-501 a.json", "SCN-502 a.json"}, hitRules(run())); d != "" {
			t.Errorf("after the abandoned calls returned: hits (want, got):\n%s", d)
		}
	})
}

// TestBuiltinDetectorsShared: the rules and units of a process count the
// abandoned calls of a built-in detector in one place.
func TestBuiltinDetectorsShared(t *testing.T) {
	a, b := BuiltinDetectors(), BuiltinDetectors()
	for _, name := range a.Names() {
		if a.abandoned[name] == nil || a.abandoned[name] != b.abandoned[name] {
			t.Errorf("%s: abandoned calls are not counted in one place", name)
		}
	}
}

// TestDetectorOutputLimits: a detector's output beyond the hit or the
// evidence limit is cut in CompareHits order and the rule is also
// rule_limit_exceeded, so the findings within the limit are kept and the
// missing rest is not silent. Output at the limit is complete.
func TestDetectorOutputLimits(t *testing.T) {
	const kib = 1 << 10
	item := model.NewString(strings.Repeat("x", kib-3), "text", model.Loc{}) // 1 KiB of JSON with quotes and comma
	cases := []struct {
		name     string
		hits     int
		evidence int // KiB per hit
		want     int
		limited  bool
	}{
		{"hits at limit", MaxContexts, 0, MaxContexts, false},
		{"hits over limit", MaxContexts + 1, 0, MaxContexts, true},
		{"evidence under limit", 3, maxEvidenceBytes / 4 / kib, 3, false},
		{"evidence over limit", 5, maxEvidenceBytes / 4 / kib, 3, true}, // the JSON around the list makes the fourth too much
		{"one hit over limit", 1, maxEvidenceBytes / kib, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := model.NewList(slices.Repeat([]model.Value{item}, c.evidence), model.Loc{})
			d := callbackDetector{run: func(context.Context, DetectInput) (DetectOutput, error) {
				var out DetectOutput
				for i := range c.hits {
					h := DetectHit{Location: Location{Path: "a.json", Line: c.hits - i}}
					if c.evidence > 0 {
						h.Evidence = map[string]model.Value{"text": text}
					}
					out.Hits = append(out.Hits, h)
				}
				return out, nil
			}}
			set := detectors(t, d)
			plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}")
			// The deadline is not under test and must not depend on the machine's load.
			out := DetectorRunner{Detectors: set, Timeout: time.Hour}.RunUnit(context.Background(), plans, detectUnit(mcpNode("a.json", "a")))
			if len(out.Hits) != c.want {
				t.Fatalf("%d hits; want %d", len(out.Hits), c.want)
			}
			for i, h := range out.Hits {
				if h.Location.Line != i+1 {
					t.Fatalf("hit %d is at line %d; want the first hits in order", i, h.Location.Line)
				}
			}
			var want []Record
			if c.limited {
				want = []Record{{Rule: "SCN-501", Unit: "u1", Reason: "rule_limit_exceeded"}}
			}
			if !slices.Equal(want, out.NotAssessed) {
				t.Errorf("not_assessed = %+v; want %+v", out.NotAssessed, want)
			}
		})
	}
}

// TestDetectorOutputValidation: output that breaks the §4.8 contract (a
// subject outside Nodes followed by UserNodes, more than 10 related
// locations, a confidence that is unknown or above the rule's default) is
// detector_error and not_assessed for that rule and unit, none of its hits
// is kept, and the next rule still runs. Valid edge values pass.
func TestDetectorOutputValidation(t *testing.T) {
	cases := []struct {
		name  string
		hit   DetectHit
		valid bool
	}{
		{"subject negative", DetectHit{Subject: -1}, false},
		{"subject past user nodes", DetectHit{Subject: 3}, false},
		{"subject in user nodes", DetectHit{Subject: 2}, true},
		{"related 11", DetectHit{Related: make([]Location, 11)}, false},
		{"related 10", DetectHit{Related: make([]Location, 10)}, true},
		{"confidence raised", DetectHit{Confidence: "high"}, false},
		{"confidence unknown", DetectHit{Confidence: "certain"}, false},
		{"confidence equal", DetectHit{Confidence: "medium"}, true},
		{"confidence lowered", DetectHit{Confidence: "low"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.hit.Location = Location{Path: "bad.json"}
			d := callbackDetector{run: func(context.Context, DetectInput) (DetectOutput, error) {
				return DetectOutput{Hits: []DetectHit{c.hit}}, nil
			}}
			set := detectors(t, d, echoDetector{})
			plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}", "SCN-502", "match: {detector: echo}")
			for _, p := range plans {
				p.Rule.Confidence = "medium"
			}
			u := detectUnit(mcpNode("a.json", "a"), mcpNode("b.json", "b"))
			u.UserNodes = model.NewIndex(mcpNode("u.json", "u"))
			out := DetectorRunner{Detectors: set}.RunUnit(context.Background(), plans, u)
			want := []string{"SCN-501 bad.json", "SCN-502 a.json", "SCN-502 b.json"}
			var wantDiag []Diagnostic
			var wantNA []Record
			if !c.valid {
				want = want[1:]
				wantDiag = []Diagnostic{{Code: DiagDetectorError, Rule: "SCN-501", Unit: "u1"}}
				wantNA = []Record{{Rule: "SCN-501", Unit: "u1", Reason: DiagDetectorError}}
			}
			if d := diff(want, hitRules(out)); d != "" {
				t.Errorf("hits (want, got):\n%s", d)
			}
			if d := diff(wantDiag, out.Diagnostics); d != "" {
				t.Errorf("diagnostics (want, got):\n%s", d)
			}
			if d := diff(wantNA, out.NotAssessed); d != "" {
				t.Errorf("not_assessed (want, got):\n%s", d)
			}
		})
	}
}

// TestDetectorRelatedOrder: the runner lists the related locations of a hit
// in source order (path, line, pointer), whatever order the detector gave,
// and does not reorder the detector's own slice.
func TestDetectorRelatedOrder(t *testing.T) {
	given := []Location{
		{Path: "b.json", Line: 1}, {Path: "a.json", Line: 10}, {Path: "a.json", Line: 2, Pointer: "/b"}, {Path: "a.json", Line: 2, Pointer: "/a"},
	}
	related := slices.Clone(given)
	d := callbackDetector{run: func(context.Context, DetectInput) (DetectOutput, error) {
		return DetectOutput{Hits: []DetectHit{{Location: Location{Path: "a.json"}, Related: related}}}, nil
	}}
	set := detectors(t, d)
	plans := detectorPlans(t, set, "SCN-501", "match: {detector: callback}")
	out := DetectorRunner{Detectors: set}.RunUnit(context.Background(), plans, detectUnit(mcpNode("a.json", "a")))
	if len(out.Hits) != 1 {
		t.Fatalf("%d hits; want 1", len(out.Hits))
	}
	want := []Location{given[3], given[2], given[1], given[0]}
	if d := diff(want, out.Hits[0].Related); d != "" {
		t.Errorf("related (want, got):\n%s", d)
	}
	if d := diff(given, related); d != "" {
		t.Errorf("the detector's slice changed (want, got):\n%s", d)
	}
}
