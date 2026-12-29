// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// The fuzz properties of Guard and UnitBudget.Admit. FuzzModelHooks calls
// checkGuardContent for any content; TestGuardContentControl proves that the
// properties reject a broken guard and a broken budget.

// unspentBudget is a wall-time budget that no input of a test uses up, so that
// the result does not depend on the load of the machine.
const unspentBudget = time.Hour

type (
	parserFunc[T any] func(context.Context, Input) (*T, []Diagnostic)
	guardFunc[T any]  func(context.Context, time.Duration, Input, func(context.Context, Input) (*T, []Diagnostic)) (*T, []Diagnostic)
	admitFunc         func(*UnitBudget, Location, Produced) Produced
)

// scriptedDoc is the tree of a scripted parser. It has a field, so that two
// trees never share an address.
type scriptedDoc struct{ _ int }

// scripted returns a parser that does what the bytes say: the first selects no
// tree (bit 0) and a panic (bit 1), each of the next eight a diagnostic.
func scripted(script []byte) parserFunc[scriptedDoc] {
	return func(_ context.Context, in Input) (*scriptedDoc, []Diagnostic) {
		if len(script) == 0 {
			return nil, nil
		}
		if script[0]&2 != 0 {
			panic("a parser bug")
		}
		var diags []Diagnostic
		for _, b := range script[1:min(len(script), 9)] {
			diags = append(diags, NewDiagnostic(Codes()[int(b)%len(Codes())], Location{Unit: in.Unit, Path: in.Path}, "scripted"))
		}
		if script[0]&1 != 0 {
			return nil, diags
		}
		return &scriptedDoc{}, diags
	}
}

// guardProblem runs the parser under the guard and compares the result with
// what the parser itself returned: the same tree, or no tree and a diagnostic
// that says why. It returns the difference, or "".
func guardProblem[T any](guard guardFunc[T], in Input, parser parserFunc[T]) string {
	var (
		doc      *T
		diags    []Diagnostic
		panicked = true
	)
	got, gotDiags := guard(context.Background(), unspentBudget, in, func(ctx context.Context, in Input) (*T, []Diagnostic) {
		d, ds := parser(ctx, in)
		doc, diags, panicked = d, slices.Clone(ds), false
		return d, ds
	})

	at := Location{Unit: in.Unit, Path: in.Path}
	refused := slices.ContainsFunc(diags, func(d Diagnostic) bool {
		return d.Class == ClassError || d.Code == CodeFileTooLarge || d.Code == CodeBinaryFile ||
			d.Code == CodeInvalidUTF8 || d.Code == CodeLineTooLong
	})
	switch {
	case panicked:
		doc, diags = nil, []Diagnostic{NewDiagnostic(CodeParseError, at, "parser failed")}
	case refused:
		doc = nil
	case doc == nil:
		diags = append(diags, NewDiagnostic(CodeParseError, at, "parser returned no document"))
	}

	if got != doc {
		return fmt.Sprintf("tree returned: %v, want: %v, or it is another tree", got != nil, doc != nil)
	}
	return cmp.Diff(diags, gotDiags)
}

// endedProblem runs the parser under a guard whose budget is spent and under
// one whose caller has gone: whatever the parser returns, there is no tree and
// exactly the diagnostic of that end.
func endedProblem[T any](guard guardFunc[T], in Input, parser parserFunc[T]) string {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	at := Location{Unit: in.Unit, Path: in.Path}
	for _, tc := range []struct {
		ctx    context.Context
		budget time.Duration
		want   Diagnostic
	}{
		{context.Background(), 0, NewDiagnostic(CodeParseTimeout, at, "parse wall-time budget exceeded")},
		{canceled, unspentBudget, NewDiagnostic(CodeParseError, at, "parse canceled")},
	} {
		doc, diags := guard(tc.ctx, tc.budget, in, parser)
		if doc != nil {
			return "a tree after the end, want " + string(tc.want.Code)
		}
		if d := cmp.Diff([]Diagnostic{tc.want}, diags); d != "" {
			return d
		}
	}
	return ""
}

// admitProblem admits the files that the bytes describe to a unit that is
// close to the node limit: the first byte is the room left, each of the next
// sixteen the number and the kinds of the nodes of one file. A file keeps all
// its nodes or none, the first refusal refuses the rest of the unit and is
// reported once, and a refused file is unparsed for the kinds it lost.
func admitProblem(admit admitFunc, script []byte) string {
	if len(script) == 0 {
		return ""
	}

	kinds := []string{KindSettings, KindCommand, KindMCPServer}
	room := int(script[0]) % 8
	budget := UnitBudget{nodes: MaxModelNodes - room}
	refused := false

	for i, b := range script[1:min(len(script), 17)] {
		at := Location{Unit: "bombs", Path: "f" + strconv.Itoa(i) + ".json"}
		in := Produced{
			Diagnostics: []Diagnostic{NewDiagnostic(CodeDuplicateKey, at, "kept")},
			Unparsed:    []Unparsed{{Unit: at.Unit, Path: at.Path, Kinds: []string{KindAgentDoc}}},
		}
		lost := map[string]bool{}
		for j := range int(b) % 6 {
			kind := kinds[(int(b)/6+j)%len(kinds)]
			in.Nodes = append(in.Nodes, model.Node{Kind: kind})
			lost[kind] = true
		}
		want := Produced{Diagnostics: slices.Clone(in.Diagnostics), Unparsed: slices.Clone(in.Unparsed)}

		if !refused && len(in.Nodes) > room {
			refused = true
			want.Diagnostics = append(want.Diagnostics, NewDiagnostic(CodeModelLimitExceeded, at, "limit: model_nodes"))
		}
		wantNodes := len(in.Nodes)
		if refused {
			wantNodes = 0
			if len(lost) > 0 {
				want.Unparsed = append(want.Unparsed, Unparsed{Unit: at.Unit, Path: at.Path, Kinds: slices.Sorted(maps.Keys(lost))})
			}
		}
		room -= wantNodes

		got := admit(&budget, at, in)
		if len(got.Nodes) != wantNodes || (wantNodes > 0 && &got.Nodes[0] != &in.Nodes[0]) {
			return fmt.Sprintf("%s: %d of %d nodes admitted, want %d", at.Path, len(got.Nodes), len(in.Nodes), wantNodes)
		}
		got.Nodes = nil
		if d := cmp.Diff(want, got); d != "" {
			return at.Path + ":\n" + d
		}
	}
	return ""
}

// checkGuardContent checks the guard on a parser scripted by the data and on a
// real parser reading the data, and the node budget on a unit described by the
// data.
func checkGuardContent(t *testing.T, data []byte) {
	t.Helper()
	in := Input{Unit: "bombs", Path: "input", Data: data}
	for _, c := range []struct{ name, problem string }{
		{"scripted parser", guardProblem(guardWithin[scriptedDoc], in, scripted(data))},
		{"ended guard", endedProblem(guardWithin[scriptedDoc], in, scripted(data))},
		{"JSONC", guardProblem(guardWithin[Tree], in, JSONC)},
		{"node budget", admitProblem((*UnitBudget).Admit, data)},
	} {
		if c.problem != "" {
			t.Fatalf("%s: %s", c.name, c.problem)
		}
	}
}

// guardSeeds are scripts of checkGuardContent: every diagnostic code beside a
// tree and without one, a panic, and units that stay within the node limit,
// meet it, cross it, and offer a small file after the crossing.
func guardSeeds() [][]byte {
	seeds := [][]byte{{}, {0}, {1}, {2}, {7, 3, 3, 2}, {5, 5, 0, 1}, {2, 3, 1, 0, 11}, {0, 0, 1, 1}}
	for i := range Codes() {
		seeds = append(seeds, []byte{0, byte(i)}, []byte{1, byte(i)})
	}
	return seeds
}

func TestGuardContent(t *testing.T) {
	t.Parallel()
	for _, seed := range guardSeeds() {
		checkGuardContent(t, seed)
	}
}

// TestGuardContentControl is the test of the test: each property reports an
// implementation that breaks it.
func TestGuardContentControl(t *testing.T) {
	t.Parallel()

	in := Input{Unit: "bombs", Path: "input"}
	cutLine := func(_ context.Context, in Input) (*scriptedDoc, []Diagnostic) {
		return &scriptedDoc{}, []Diagnostic{NewDiagnostic(CodeLineTooLong, Location{Unit: in.Unit, Path: in.Path}, "scripted")}
	}

	bare := func(ctx context.Context, _ time.Duration, in Input, parser func(context.Context, Input) (*scriptedDoc, []Diagnostic)) (*scriptedDoc, []Diagnostic) {
		return parser(ctx, in)
	}
	silent := func(ctx context.Context, budget time.Duration, in Input, parser func(context.Context, Input) (*scriptedDoc, []Diagnostic)) (*scriptedDoc, []Diagnostic) {
		doc, _ := guardWithin(ctx, budget, in, parser)
		return doc, nil
	}
	forgetful := func(b *UnitBudget, at Location, p Produced) Produced {
		out := b.Admit(at, p)
		b.exceeded = false
		return out
	}
	unlimited := func(_ *UnitBudget, _ Location, p Produced) Produced { return p }

	for _, tc := range []struct{ name, problem, want string }{
		{"a partial tree is kept", guardProblem(bare, in, cutLine), "tree returned: true, want: false"},
		{"the refusal is not reported", guardProblem(silent, in, cutLine), string(CodeLineTooLong)},
		{"a missing tree is not reported", guardProblem(bare, in, scripted([]byte{1})), string(CodeParseError)},
		{"the budget is ignored", endedProblem(bare, in, scripted([]byte{0})), "a tree after the end"},
		{"no node limit", admitProblem(unlimited, []byte{2, 3}), "f0.json: 3 of 3 nodes admitted, want 0"},
		{"a small file after the crossing", admitProblem(forgetful, []byte{2, 3, 1}), "f1.json: 1 of 1 nodes admitted, want 0"},
	} {
		if !strings.Contains(tc.problem, tc.want) {
			t.Errorf("%s: problem %q does not contain %q", tc.name, tc.problem, tc.want)
		}
	}
}
