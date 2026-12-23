// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// equivInputs are the commands of the equivalence harness: every corpus row,
// the C and T(C) of 3,000 generated property cases, word parts that repeat
// in different quoting, and each of them once more with a final pipe or list
// operator, the input of the pipeAtEnd shortcut.
func equivInputs(t *testing.T) []string {
	t.Helper()
	var base []string
	for _, l := range loadCorpus(t) {
		base = append(base, l.Cmd)
	}
	src := propertySources(t)
	for i := range 3000 {
		r := rand.New(rand.NewPCG(2120, uint64(i))) //nolint:gosec // G404: deterministic test generator, not a secret
		pc := genCase(r, src)
		base = append(base, pc.c, pc.tc)
	}
	base = append(base,
		`echo $(git push) "$(git push)" $(git push) "$(ls)"`, `echo ${a:-$(b)} "${a:-$(b)}" ${a:-$(b)}`,
		"echo `ls` \"`ls`\" `ls`", `echo $'a' "$'a'" $'a' $"a"`, `x=$(ls) y="$(ls)" cat "$x" $(ls)`,
		`echo "$(echo "$(git push)")" $(echo "$(git push)")`, `echo $((1+2)) "$((1+2))" $((1+2))`,
		"echo $(a\nb) $(a\nb)", `echo "$(a \"b\")" $(a "b")`, `cat <(ls) <(ls) "$(cat <(ls))"`,
	)
	ends := []string{" |", "|", " &&", "||\n", " | \n"}
	out := make([]string, 0, 2*len(base))
	for i, c := range base {
		out = append(out, c, c+ends[i%len(ends)])
	}
	return out
}

// errKind is the part of an Unwrap error that Classify reports.
func errKind(err error) string {
	var le *LimitError
	var se *SyntaxError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &le):
		return "limit:" + le.Limit
	case errors.As(err, &se):
		return "syntax"
	}
	return "other"
}

// walkSegments walks f with a fresh walker. With src empty, walker.part
// prints every word part (no memo); prefill seeds the memo of unquoted parts.
func walkSegments(f *syntax.File, src string, prefill map[string]string) ([]Segment, error) {
	w := walker{printer: syntax.NewPrinter(), src: src}
	w.printed[0] = prefill
	w.visit(f, 0)
	return w.segs, w.err
}

// TestShortcutsEquivalent is the committed equivalence harness of the two
// shortcuts of parseTree: Classify depends on the text only
// through unwrapTree, so a shortcut changes no classification when
//
//   - unwrapTree with the pipeAtEnd shortcut (quick) returns the same
//     effective segments and the same kind of error as without it, and
//   - walking a tree with the memo of walker.part (keyed by source text)
//     gives the same segments as printing every part.
func TestShortcutsEquivalent(t *testing.T) {
	t.Parallel()
	quickHits, memoUsed := 0, 0
	for _, cmd := range equivInputs(t) {
		qe, _, qerr := unwrapTree(cmd, true)
		fe, _, ferr := unwrapTree(cmd, false)
		if errKind(qerr) != errKind(ferr) || !reflect.DeepEqual(qe, fe) {
			t.Fatalf("pipeAtEnd shortcut changes %q: %v %+v, without it %v %+v", cmd, qerr, qe, ferr, fe)
		}
		if pipeAtEnd(cmd) && qerr != nil {
			quickHits++
		}
		_, f, err := parseTree(cmd, false)
		if err != nil {
			continue
		}
		w := walker{printer: syntax.NewPrinter(), src: cmd}
		w.visit(f, 0)
		plain, perr := walkSegments(f, "", nil)
		if (w.err == nil) != (perr == nil) || !reflect.DeepEqual(w.segs, plain) {
			t.Fatalf("print memo changes %q: %+v (%v), without it %+v (%v)", cmd, w.segs, w.err, plain, perr)
		}
		if len(w.printed[0])+len(w.printed[1]) > 0 {
			memoUsed++
		}
	}
	// The harness is not vacuous: both shortcuts were taken often.
	if quickHits < 3000 || memoUsed < 250 {
		t.Fatalf("pipeAtEnd shortcut taken %d times, memo used for %d commands; want at least 3000 and 250", quickHits, memoUsed)
	}
}

// TestShortcutsEquivalentCatchesWrongMemo is the negative control of the memo
// comparison: a memo entry that maps a text to another command's print must
// change the segments that the harness compares.
func TestShortcutsEquivalentCatchesWrongMemo(t *testing.T) {
	t.Parallel()
	cmd := `echo $(git push)`
	_, f, err := parseTree(cmd, false)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := walkSegments(f, cmd, nil)
	bad, _ := walkSegments(f, cmd, map[string]string{"$(git push)": "$(ls)"})
	plain, _ := walkSegments(f, "", nil)
	if !reflect.DeepEqual(good, plain) || reflect.DeepEqual(bad, plain) {
		t.Fatalf("the comparison does not tell a wrong memo apart: good %+v, bad %+v, plain %+v", good, bad, plain)
	}
}
