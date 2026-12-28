// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package dettest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// Check runs d on in three times: twice as given and once with the nodes
// shuffled and each kind re-sorted by its index (see reshuffled), the hit
// subjects of that run mapped back to the original positions. Each run gets
// its own copy of the params, changed paths and node indexes. It rejects a
// panic, and mutation of any of these copies even with stable output. It
// returns an error when the runs do not agree on failing, when the outputs
// are not byte-identical, when the hits are not in rules.CompareHits order or
// the unassessed records not in (path, reason, detail) order, or when a
// hit has more than rules.MaxRelated related locations or has them out of
// rules.CompareLocations order. The error names the run, not the output.
func Check(ctx context.Context, d rules.Detector, in rules.DetectInput) error {
	if in.Nodes == nil {
		in.Nodes = model.NewIndex()
	}
	var first []byte
	for i := range 3 {
		nodes, user := in.Nodes, in.UserNodes
		var nodeOrig, userOrig []int
		if i == 2 {
			nodes, nodeOrig = reshuffled(nodes)
			if user != nil {
				user, userOrig = reshuffled(user)
			}
		}
		run := in
		run.Nodes = copyIndex(nodes)
		run.UserNodes = copyIndex(user)
		params, err := copyParams(in.Params)
		if err != nil {
			return err
		}
		run.Params = params
		run.ConfigChanged = slices.Clone(in.ConfigChanged)
		wantParams, err := copyParams(in.Params)
		if err != nil {
			return err
		}
		out, err := detect(ctx, d, run)
		if errors.Is(err, errPanic) {
			return fmt.Errorf("dettest: run %d: %w", i+1, err)
		}
		if !reflect.DeepEqual(nodes.Nodes(), run.Nodes.Nodes()) ||
			(user != nil && !reflect.DeepEqual(user.Nodes(), run.UserNodes.Nodes())) {
			return fmt.Errorf("dettest: run %d: detector mutated node input", i+1)
		}
		if !reflect.DeepEqual(wantParams, run.Params) || !slices.Equal(in.ConfigChanged, run.ConfigChanged) {
			return fmt.Errorf("dettest: run %d: detector mutated its params or changed paths", i+1)
		}
		if i == 2 {
			mapSubjects(out.Hits, nodeOrig, userOrig)
		}
		if err == nil {
			if !slices.IsSortedFunc(out.Hits, rules.CompareHits) {
				return fmt.Errorf("dettest: run %d: hits are not sorted by (path, line, pointer, evidence)", i+1)
			}
			for _, h := range out.Hits {
				if len(h.Related) > rules.MaxRelated {
					return fmt.Errorf("dettest: run %d: a hit has more than %d related locations", i+1, rules.MaxRelated)
				}
				if !slices.IsSortedFunc(h.Related, rules.CompareLocations) {
					return fmt.Errorf("dettest: run %d: related locations are not in source order (path, line, pointer)", i+1)
				}
			}
			if !slices.IsSortedFunc(out.Unassessed, compareUnassessed) {
				return fmt.Errorf("dettest: run %d: unassessed are not sorted by (path, reason, detail)", i+1)
			}
		}
		got, err := json.Marshal(struct {
			Failed bool
			Out    rules.DetectOutput
		}{err != nil, out})
		if err != nil {
			return fmt.Errorf("dettest: run %d: encode output: %w", i+1, err)
		}
		if i == 0 {
			first = got
		} else if !bytes.Equal(first, got) {
			return fmt.Errorf("dettest: run %d: output differs from run 1", i+1)
		}
	}
	return nil
}

var errPanic = errors.New("detector panicked")

// detect calls d.Detect; a panic is errPanic, without the panic value, which
// may hold input content.
func detect(ctx context.Context, d rules.Detector, in rules.DetectInput) (out rules.DetectOutput, err error) {
	defer func() {
		if recover() != nil {
			out, err = rules.DetectOutput{}, errPanic
		}
	}()
	return d.Detect(ctx, in)
}

// Run calls Check and fails t on an error; it returns the output of one more
// run.
func Run(t testing.TB, d rules.Detector, in rules.DetectInput) rules.DetectOutput {
	t.Helper()
	if err := Check(context.Background(), d, in); err != nil {
		t.Fatalf("%s: %v", d.Name(), err)
	}
	out, err := detect(context.Background(), d, in)
	if err != nil {
		t.Fatalf("%s: Detect: %v", d.Name(), err)
	}
	return out
}

// reshuffled returns a new index of the nodes of ix, shuffled and each kind
// re-sorted by its index: the order of the kinds is permuted (see
// shuffledKinds), and then the slots of each kind are filled with that kind's
// nodes in model order. ByKind is unchanged; the interleaving of kinds in
// Nodes is not, if there is more than one kind. orig[i] is the original
// position of the node at position i.
func reshuffled(ix *model.Index) (shuffled *model.Index, orig []int) {
	nodes := ix.Nodes()
	kinds := make([]string, len(nodes))
	byKind := map[string][]int{}
	for i, n := range nodes {
		kinds[i] = n.Kind
		byKind[n.Kind] = append(byKind[n.Kind], i)
	}
	shuffled = model.NewIndex()
	next := map[string]int{}
	for _, kind := range shuffledKinds(kinds) {
		j := byKind[kind][next[kind]]
		next[kind]++
		shuffled.Add(nodes[j])
		orig = append(orig, j)
	}
	return shuffled, orig
}

// shuffledKinds returns kinds reversed or, where that is the same order,
// rotated by one, which changes every order of more than one kind. The
// permutation is fixed, so the harness has no randomness.
func shuffledKinds(kinds []string) []string {
	out := slices.Clone(kinds)
	slices.Reverse(out)
	if len(kinds) > 0 && slices.Equal(out, kinds) {
		return append(out[1:], kinds[0])
	}
	return out
}

// mapSubjects maps the subjects of hits from a reshuffled run back to the
// original positions: nodeOrig for Nodes, userOrig for UserNodes after them.
// A subject out of range is left as it is.
func mapSubjects(hits []rules.DetectHit, nodeOrig, userOrig []int) {
	for i, h := range hits {
		switch s := h.Subject; {
		case s >= 0 && s < len(nodeOrig):
			hits[i].Subject = nodeOrig[s]
		case s >= len(nodeOrig) && s < len(nodeOrig)+len(userOrig):
			hits[i].Subject = len(nodeOrig) + userOrig[s-len(nodeOrig)]
		}
	}
}

// copyParams returns a deep copy of params through JSON, so that one run
// cannot change what the next sees.
func copyParams(params map[string]any) (map[string]any, error) {
	if params == nil {
		return nil, nil
	}
	b, err := json.Marshal(params)
	if err != nil {
		return nil, errors.New("dettest: params are not JSON")
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, errors.New("dettest: params are not JSON")
	}
	return out, nil
}

func compareUnassessed(a, b rules.Unassessed) int {
	return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason), strings.Compare(a.Detail, b.Detail))
}

// copyIndex preserves model order and copies Node's exported mutable slices.
func copyIndex(ix *model.Index) *model.Index {
	if ix == nil {
		return nil
	}
	nodes := ix.Nodes()
	for i := range nodes {
		nodes[i].Fields = slices.Clone(nodes[i].Fields)
		nodes[i].AlsoReadBy = slices.Clone(nodes[i].AlsoReadBy)
	}
	return model.NewIndex(nodes...)
}
