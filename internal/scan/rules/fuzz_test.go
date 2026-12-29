// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"math"
	"runtime/metrics"
	"testing"
	"time"

	builtin "github.com/secruna/secruna/rules"
)

// FuzzRuleFile is the rule-file target of scan-engine §13.4:
// random rule YAML yields either a load error or a complete plan, never both,
// never neither and never a panic, within one second per input and with the
// heap below 300 MB after it. The seeds are the built-in rule files and a few
// malformed documents. Each input also exercises evaluator refinement and
// exact numeric comparison (scan-engine §4.4–4.5).
func FuzzRuleFile(f *testing.F) {
	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		f.Fatalf("no built-in rule files to seed from: %v", err)
	}

	for _, name := range names {
		data, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			f.Fatalf("read %s: %v", name, err)
		}

		f.Add(data)
	}

	for _, seed := range []string{
		"", "{}", "[]", "schema: secruna.rule/v1\n", "a: &x [*x]\n", string(aliasBomb()), "--- a\n--- b\n", "a: {b: [c, {d: e}]}\n",
		"schema: secruna.rule/v1\nid: SCN-999\nmatch: {let: {a: {path: /x, equals: 1}}}\n",
	} {
		f.Add([]byte(seed))
	}

	seedEvalRefinement(f)
	seedExactNumberComparison(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		type result struct {
			plan *Plan
			err  error
		}

		done := make(chan result, 1)

		go func() {
			plan, err := Compile(data)
			done <- result{plan, err}
		}()

		var r result

		// A watchdog, not a measurement after the fact: a Compile that hangs
		// fails here after one second instead of at the fuzz timeout.
		select {
		case r = <-done:
		case <-time.After(time.Second):
			t.Fatal("Compile did not return within one second")
		}

		if heap := heapBytes(); heap > maxHeap {
			t.Fatalf("heap is %d bytes after Compile, above %d", heap, maxHeap)
		}

		switch {
		case r.err != nil && r.plan != nil:
			t.Fatal("Compile returned a plan and an error") // the error can quote the input, and the log is public
		case r.err != nil && r.err.Error() == "":
			t.Fatal("Compile returned an error without a message")
		case r.err == nil:
			if problem := incomplete(r.plan); problem != "" {
				t.Fatalf("Compile returned no error and an incomplete plan: %s", problem)
			}
		}
		var encoded [32]byte
		copy(encoded[:], data)
		var input evaluationFuzzInput
		if _, err := binary.Decode(encoded[:], binary.LittleEndian, &input); err != nil {
			t.Fatal(err)
		}
		checkEvalRefinement(t, input.Seed)
		checkExactNumberComparison(t, input.Value, input.Coefficient, input.Exponent)
	})
}

// evaluationFuzzInput keeps independent mutable inputs for both properties.
// Short inputs are zero-padded; longer inputs still reach the rule parser whole.
type evaluationFuzzInput struct {
	Seed                         uint64
	Value, Coefficient, Exponent int64
}

func addEvaluationSeed(f *testing.F, input evaluationFuzzInput) {
	f.Helper()
	var encoded [32]byte
	if _, err := binary.Encode(encoded[:], binary.LittleEndian, input); err != nil {
		f.Fatal(err)
	}
	f.Add(encoded[:])
}

// maxHeap is the heap bound of the parser fuzz targets (scan-engine §13.4).
const maxHeap = 300 << 20

// heapBytes is the size of the live and not yet collected heap objects.
func heapBytes() uint64 {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)

	if sample[0].Value.Kind() != metrics.KindUint64 {
		return math.MaxUint64 // an unreadable heap is not below the bound
	}

	return sample[0].Value.Uint64()
}

// incomplete names what a plan without a load error lacks, or returns "": a
// rule, one selector per match selector and branch in file order, and for
// each selector every let binding in file order.
func incomplete(p *Plan) string {
	if p == nil || p.Rule == nil {
		return "no rule"
	}

	want := len(p.Rule.Match.Branches)
	if p.Rule.Match.Selector != nil {
		want++
	}

	if len(p.selectors) != want {
		return fmt.Sprintf("%d selectors for %d in the rule", len(p.selectors), want)
	}

	for i, s := range p.selectors {
		if s.sel == nil {
			return fmt.Sprintf("selector %d is nil", i)
		}

		if len(s.lets) != len(s.sel.Let) {
			return fmt.Sprintf("selector %d has %d let names for %d bindings", i, len(s.lets), len(s.sel.Let))
		}

		for j, name := range s.lets {
			if _, ok := s.sel.Let[name]; !ok {
				return fmt.Sprintf("selector %d names an unbound let at %d", i, j)
			}
		}
	}

	return ""
}
