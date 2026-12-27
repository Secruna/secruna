// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package dettest

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// fileDetector reports one hit per distinct file of the unit's nodes. With
// sorted false it collects the files in a map and ranges over it without
// sorting, the defect the harness exists to catch.
type fileDetector struct{ sorted bool }

func (fileDetector) Name() string                                      { return "files" }
func (fileDetector) Version() int                                      { return 1 }
func (fileDetector) Kinds() []string                                   { return []string{"mcp_server"} }
func (fileDetector) CheckParams(map[string]any, rules.DataLists) error { return nil }

func (d fileDetector) Detect(_ context.Context, in rules.DetectInput) (rules.DetectOutput, error) {
	files := map[string]int{}
	for i, n := range in.Nodes.Nodes() {
		files[n.File] = i
	}
	var out rules.DetectOutput
	for file, i := range files {
		out.Hits = append(out.Hits, rules.DetectHit{Subject: i, Location: rules.Location{Path: file, Line: 1}})
	}
	if d.sorted {
		slices.SortFunc(out.Hits, rules.CompareHits)
	}
	return out, nil
}

// countingDetector keeps state between calls, so its second run differs from
// its first although each output is sorted.
type countingDetector struct {
	calls  *int
	stable bool // the output does not show the count
}

func (countingDetector) Name() string                                      { return "counting" }
func (countingDetector) Version() int                                      { return 1 }
func (countingDetector) Kinds() []string                                   { return nil }
func (countingDetector) CheckParams(map[string]any, rules.DataLists) error { return nil }

func (d countingDetector) Detect(context.Context, rules.DetectInput) (rules.DetectOutput, error) {
	*d.calls++
	if d.stable {
		return rules.DetectOutput{}, nil
	}
	return rules.DetectOutput{Hits: []rules.DetectHit{{
		Location: rules.Location{Path: "a.json"},
		Evidence: map[string]model.Value{"calls": model.NewInt(int64(*d.calls), model.Loc{})},
	}}}, nil
}

func input(n int) rules.DetectInput {
	nodes := make([]model.Node, n)
	for i := range nodes {
		nodes[i] = model.Node{Kind: "mcp_server", Unit: "u1", File: fmt.Sprintf("f%03d.json", i)}
	}
	return rules.DetectInput{Rule: rules.RuleRef{ID: "SCN-501", Version: 1}, Unit: "u1", Nodes: model.NewIndex(nodes...)}
}

// TestCheckCatchesMapOrder: the harness fails a detector that ranges over a
// map without sorting (64 keys: an unsorted order is all but certain, and
// the harness requires sorted output) and passes the same detector with the
// sort.
func TestCheckCatchesMapOrder(t *testing.T) {
	in := input(64)
	if err := Check(context.Background(), fileDetector{sorted: false}, in); err == nil {
		t.Error("Check passed a detector that ranges over a map without sorting")
	}
	if err := Check(context.Background(), fileDetector{sorted: true}, in); err != nil {
		t.Errorf("Check failed a sorted detector: %v", err)
	}
	if got := Run(t, fileDetector{sorted: true}, in); len(got.Hits) != 64 {
		t.Errorf("Run returned %d hits, want 64", len(got.Hits))
	}
}

// TestCheckCatchesRunToRunDifference: output that is sorted but differs
// between two runs on the same input fails the byte-identity check.
func TestCheckCatchesRunToRunDifference(t *testing.T) {
	calls := 0
	err := Check(context.Background(), countingDetector{calls: &calls}, input(1))
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("Check = %v; want a run-to-run difference", err)
	}
	if calls != 2 {
		t.Errorf("Detect called %d times, want 2 (Check stops at the first difference)", calls)
	}
	calls = 0
	if err := Check(context.Background(), countingDetector{calls: &calls, stable: true}, input(1)); err != nil || calls != 3 {
		t.Errorf("Check = %v after %d calls; want nil after 3 (twice, then once on the shuffled nodes)", err, calls)
	}
}

// mixedInput has nodes of two kinds, interleaved.
func mixedInput() rules.DetectInput {
	var nodes []model.Node
	for i := range 6 {
		kind := []string{"mcp_server", "hook"}[i%2]
		nodes = append(nodes, model.Node{Kind: kind, Unit: "u1", File: fmt.Sprintf("f%d.json", i)})
	}
	return rules.DetectInput{Unit: "u1", Nodes: model.NewIndex(nodes...)}
}

func files(nodes []model.Node) []string {
	var out []string
	for _, n := range nodes {
		out = append(out, n.File)
	}
	return out
}

// TestShuffledRunKeepsKindOrder: the third run's index has the nodes
// shuffled and each kind re-sorted by its index: ByKind is model order, the
// interleaving of kinds is not, and the returned map gives each new
// position's original position.
func TestShuffledRunKeepsKindOrder(t *testing.T) {
	ix := mixedInput().Nodes
	got, orig := reshuffled(ix)
	for _, kind := range ix.Kinds() {
		if !slices.Equal(files(ix.ByKind(kind)), files(got.ByKind(kind))) {
			t.Errorf("ByKind(%s) = %v; want %v", kind, files(got.ByKind(kind)), files(ix.ByKind(kind)))
		}
	}
	if slices.Equal(files(ix.Nodes()), files(got.Nodes())) {
		t.Errorf("shuffled run sees the original order %v", files(got.Nodes()))
	}
	for i, n := range got.Nodes() {
		if n.File != ix.Nodes()[orig[i]].File {
			t.Errorf("position %d maps to %d (%s); node is %s", i, orig[i], ix.Nodes()[orig[i]].File, n.File)
		}
	}
}

// TestShuffledRunChangesMixedKinds: the shuffled run changes the interleaving
// of every input with more than one kind, also when the kinds read the same
// backwards. With one kind, model order is the only order.
func TestShuffledRunChangesMixedKinds(t *testing.T) {
	cases := []struct {
		name  string
		kinds []string
		same  bool
	}{
		{"empty", nil, true},
		{"one kind", []string{"a", "a", "a"}, true},
		{"two kinds", []string{"a", "b"}, false},
		{"palindrome", []string{"a", "b", "a"}, false},
		{"palindrome, equal ends", []string{"a", "a", "b", "a", "a"}, false},
		{"palindrome, even", []string{"a", "b", "b", "a"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix := model.NewIndex()
			for i, kind := range c.kinds {
				ix.Add(model.Node{Kind: kind, File: fmt.Sprintf("f%d.json", i)})
			}
			got, orig := reshuffled(ix)
			if same := slices.Equal(files(ix.Nodes()), files(got.Nodes())); same != c.same {
				t.Errorf("order %v -> %v; want same = %v", files(ix.Nodes()), files(got.Nodes()), c.same)
			}
			for _, kind := range ix.Kinds() {
				if !slices.Equal(files(ix.ByKind(kind)), files(got.ByKind(kind))) {
					t.Errorf("ByKind(%s) = %v; want %v", kind, files(got.ByKind(kind)), files(ix.ByKind(kind)))
				}
			}
			for i, n := range got.Nodes() {
				if n.File != ix.Nodes()[orig[i]].File {
					t.Errorf("position %d maps to %d; node is %s", i, orig[i], n.File)
				}
			}
		})
	}
}

// orderDetector reports the file of the first node in Nodes() order, which
// depends on how kinds are interleaved; with byKind it reports the first
// mcp_server instead, which does not.
type orderDetector struct{ byKind bool }

func (orderDetector) Name() string                                      { return "order" }
func (orderDetector) Version() int                                      { return 1 }
func (orderDetector) Kinds() []string                                   { return []string{"mcp_server", "hook"} }
func (orderDetector) CheckParams(map[string]any, rules.DataLists) error { return nil }

func (d orderDetector) Detect(_ context.Context, in rules.DetectInput) (rules.DetectOutput, error) {
	for i, n := range in.Nodes.Nodes() {
		if !d.byKind || n.Kind == "mcp_server" {
			return rules.DetectOutput{Hits: []rules.DetectHit{{Subject: i, Location: rules.Location{Path: n.File}}}}, nil
		}
	}
	return rules.DetectOutput{}, nil
}

// TestCheckCatchesInterleavingDependence: output that depends on the
// interleaving of kinds fails the shuffled run; output that depends only on
// model order within a kind passes, its subject mapped back.
func TestCheckCatchesInterleavingDependence(t *testing.T) {
	err := Check(context.Background(), orderDetector{}, mixedInput())
	if err == nil || !strings.Contains(err.Error(), "run 3") {
		t.Errorf("Check = %v; want a difference in run 3", err)
	}
	if err := Check(context.Background(), orderDetector{byKind: true}, mixedInput()); err != nil {
		t.Errorf("Check failed an interleaving-independent detector: %v", err)
	}
	in := mixedInput()
	in.UserNodes, in.Nodes = in.Nodes, model.NewIndex()
	if err := Check(context.Background(), orderDetector{byKind: true}, in); err != nil {
		t.Errorf("Check on user nodes only: %v", err)
	}
}

type mutatingDetector struct {
	fileDetector
	user     bool
	mutation string
}

func (d mutatingDetector) Detect(_ context.Context, in rules.DetectInput) (rules.DetectOutput, error) {
	ix := in.Nodes
	if d.user {
		ix = in.UserNodes
	}
	switch d.mutation {
	case "add":
		ix.Add(model.Node{Kind: "mcp_server", File: "extra.json"})
	case "fields":
		ix.Nodes()[0].Fields[0].Key = "changed"
	case "clients":
		ix.ByKind("mcp_server")[0].AlsoReadBy[0] = "changed"
	}
	return rules.DetectOutput{}, nil // stable output must not hide input mutation
}

// callDetector runs a function as its Detect.
type callDetector struct {
	fileDetector
	run func(rules.DetectInput)
}

func (d callDetector) Detect(_ context.Context, in rules.DetectInput) (rules.DetectOutput, error) {
	d.run(in)
	return rules.DetectOutput{}, nil
}

// TestCheckRejectsInputMutation: a change to the params, at any depth, or to
// the changed paths fails the harness and does not reach the caller's input.
func TestCheckRejectsInputMutation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(rules.DetectInput)
	}{
		{"param added", func(in rules.DetectInput) { in.Params["extra"] = true }},
		{"param removed", func(in rules.DetectInput) { delete(in.Params, "triggers") }},
		{"param nested", func(in rules.DetectInput) {
			if triggers, ok := in.Params["triggers"].([]any); ok {
				triggers[0] = "changed"
			}
		}},
		{"changed paths", func(in rules.DetectInput) { in.ConfigChanged[0] = "changed" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := input(1)
			in.Params = map[string]any{"triggers": []any{"push"}}
			in.ConfigChanged = []string{"a.json"}
			err := Check(context.Background(), callDetector{run: c.mutate}, in)
			if err == nil || !strings.Contains(err.Error(), "mutated") {
				t.Errorf("Check = %v; want an input mutation error", err)
			}
			triggers, _ := in.Params["triggers"].([]any)
			if len(in.Params) != 1 || len(triggers) != 1 || triggers[0] != "push" || in.ConfigChanged[0] != "a.json" {
				t.Errorf("Check changed the caller's input: %v %v", in.Params, in.ConfigChanged)
			}
		})
	}
}

// TestCheckReportsPanic: a panicking detector is an error that names the run
// and not the panic value, which may hold input content.
func TestCheckReportsPanic(t *testing.T) {
	d := callDetector{run: func(rules.DetectInput) { panic("input content") }}
	err := Check(context.Background(), d, input(1))
	if err == nil || !strings.Contains(err.Error(), "run 1: detector panicked") || strings.Contains(err.Error(), "content") {
		t.Errorf("Check = %v; want a panic in run 1 without its value", err)
	}
}

func TestCheckRejectsNodeMutation(t *testing.T) {
	for _, user := range []bool{false, true} {
		for _, mutation := range []string{"add", "fields", "clients"} {
			t.Run(fmt.Sprintf("user=%v/%s", user, mutation), func(t *testing.T) {
				n := model.Node{Kind: "mcp_server", File: "a.json", Fields: []model.Member{{Key: "name"}}, AlsoReadBy: []string{"cursor"}}
				in := rules.DetectInput{Nodes: model.NewIndex(n), UserNodes: model.NewIndex(n)}
				err := Check(context.Background(), mutatingDetector{user: user, mutation: mutation}, in)
				if err == nil || !strings.Contains(err.Error(), "mutated") {
					t.Errorf("Check = %v; want input mutation error", err)
				}
				for _, ix := range []*model.Index{in.Nodes, in.UserNodes} {
					nodes := ix.Nodes()
					if len(nodes) != 1 || nodes[0].Fields[0].Key != "name" || nodes[0].AlsoReadBy[0] != "cursor" {
						t.Error("Check changed caller input")
					}
				}
			})
		}
	}
}

// relatedDetector reports one hit with the given related locations.
type relatedDetector struct {
	fileDetector
	related []rules.Location
}

func (d relatedDetector) Detect(context.Context, rules.DetectInput) (rules.DetectOutput, error) {
	return rules.DetectOutput{Hits: []rules.DetectHit{{Location: rules.Location{Path: "a.json"}, Related: d.related}}}, nil
}

// TestCheckRelated: related locations out of source order, or more of them
// than a hit may carry, fail the harness even though every run agrees.
func TestCheckRelated(t *testing.T) {
	cases := []struct {
		name    string
		related []rules.Location
		want    string // "" passes
	}{
		{"none", nil, ""},
		{"sorted", []rules.Location{{Path: "a", Line: 2, Pointer: "/b"}, {Path: "a", Line: 10, Pointer: "/a"}, {Path: "b", Line: 1}}, ""},
		{"at the limit", make([]rules.Location, rules.MaxRelated), ""},
		{"path", []rules.Location{{Path: "b"}, {Path: "a"}}, "source order"},
		{"line", []rules.Location{{Path: "a", Line: 10}, {Path: "a", Line: 2}}, "source order"},
		{"pointer", []rules.Location{{Path: "a", Line: 1, Pointer: "/b"}, {Path: "a", Line: 1, Pointer: "/a"}}, "source order"},
		{"over the limit", make([]rules.Location, rules.MaxRelated+1), "related locations"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Check(context.Background(), relatedDetector{related: c.related}, input(1))
			if c.want == "" && err != nil {
				t.Errorf("Check = %v; want nil", err)
			}
			if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("Check = %v; want an error about %q", err, c.want)
			}
		})
	}
}
