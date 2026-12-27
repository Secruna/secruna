// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// severalWindows is the length of a text that spans more than two scan windows. The 2 MiB input
// of TestDetectorOptimizationEquivalent covers the size; these cases cover the traversal.
const severalWindows = 2*scanWindow + scanWindow/2

// TestAssignmentPrefilters bounds unnecessary regex work without timing the
// machine: a nil regex traps any search that the necessary conditions exclude.
// Differential tests below separately prove that possible matches still run.
func TestAssignmentPrefilters(t *testing.T) {
	for _, p := range append(Patterns(), Pattern{
		ID: "custom:run", Expr: `{{keys}}=(?P<s>[0-9]{32,})`, KeyHints: []string{"acme"},
	}) {
		if len(p.KeyHints) == 0 {
			continue
		}
		t.Run(p.ID, func(t *testing.T) {
			tab, err := compileTable([]Pattern{p}, placeholderExprs())
			if err != nil {
				t.Fatal(err)
			}
			text := "content=" + strings.Repeat("x", severalWindows)
			if p.ID == "custom:run" {
				text = "acme=" + strings.Repeat("12 ", 1024)
			}
			if got := originalFind(tab, text, 0, true, true); len(got) != 0 {
				t.Fatal("prefilter fixture unexpectedly matches")
			}
			tab.patterns[0].re = nil
			defer func() {
				if recover() != nil {
					t.Error("impossible assignment reached the regex engine")
				}
			}()
			if got := tab.assignmentSpans(text, 0); len(got) != 0 {
				t.Fatal("impossible assignment returned spans")
			}
		})
	}
}

func TestAssignmentOptimizationEquivalent(t *testing.T) {
	tab, err := compileTable(append(Patterns(),
		Pattern{ID: "custom:run", Expr: `{{keys}}=(?P<s>[0-9]{32,})`, KeyHints: []string{"acme"}},
		// Neither an optional literal nor a Unicode run can exclude input.
		Pattern{ID: "custom:fallback", Expr: `(?:{{keys}})?(?P<s>[αβ]{8,})`, KeyHints: []string{"acme"}},
	), placeholderExprs())
	if err != nil {
		t.Fatal(err)
	}
	// Disabling only the new prefilters recreates the pre-change assignment
	// traversal. Compare raw spans before merging so neither omissions nor
	// reordering can be hidden by another pattern's coverage. Public detection
	// and both redaction forms have the independent originalFind oracle in
	// TestDetectorOptimizationEquivalent and FuzzDetectorEquivalent.
	oracle := *tab
	oracle.patterns = slices.Clone(tab.patterns)
	for i := range oracle.patterns {
		oracle.patterns[i].literals = nil
		oracle.patterns[i].run = nil
	}
	for _, tc := range []struct{ name, text, key string }{
		{"empty", "", ""},
		{"large-no-hint", strings.Repeat("x", severalWindows), "content"},
		{"tail", strings.Repeat("x ", severalWindows/2) + "password=" + strings.Repeat("0", 8), "content"},
		{"consumed-hint", "password=password =" + strings.Repeat("0", 8), "password"},
		{"folded-hint", "api_Key=" + strings.Repeat("0", 8), ""},
		{"key-prefix", strings.Repeat("0", 8), "api_Key"},
		{"invalid-utf8", "\xff\x00Paſſword=" + strings.Repeat("0", 8), "content"},
		{"reference", "password=${ACME}", "password"},
		{"default", "password=${ACME:-" + strings.Repeat("0", 8) + "}", "password"},
		{"reference-inner-hint", "password=${ACME:-password=" + strings.Repeat("0", 8) + "}", ""},
		{"run-present", "acme=" + strings.Repeat("1", 32), ""},
		{"run-absent", "acme=" + strings.Repeat("12 ", 128), ""},
		{"fallback", strings.Repeat("αβ", 4), ""},
		{"window-context", "password" + strings.Repeat(" ", scanWindow+1) + "=" + strings.Repeat("0", 8), ""},
		{"boundary", strings.Repeat(". ", scanWindow/2-3) + "password=" + strings.Repeat("0", 8), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, prefix := range []string{"", tc.key + "="} {
				text := prefix + tc.text
				want := oracle.assignmentSpans(text, len(prefix))
				if got := tab.assignmentSpans(text, len(prefix)); !reflect.DeepEqual(got, want) {
					t.Fatalf("assignment spans/order: got %v, want %v", got, want)
				}
			}
		})
	}
}

// TestAssignmentRunsEquivalent compares the detector with the original
// traversal on random runs of key names, operators, quotes and values, where an
// assignment may start inside the value of an earlier one.
func TestAssignmentRunsEquivalent(t *testing.T) {
	t.Parallel()

	tab, err := builtin()
	if err != nil {
		t.Fatal(err)
	}
	fragments := []string{
		"password", "paſſword", "api_key", "api key", "access key", "toKen", "credentials", "key", "signature", "=", "=", ":", ":=", "=>",
		" ", " ", "\n", "\"", "'", ",", "&", "${A:-", "}", "é", "\xff", ".", "-", "00000000", "Zq7mWp2xLk9v",
		"Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X", strings.Repeat("password=", 12), strings.Repeat("key=", 30),
	}
	r := rand.New(rand.NewPCG(203, 2026)) //nolint:gosec // G404: deterministic test input, not a secret
	overlaps := 0
	for range 300 {
		var b strings.Builder
		for range 1 + r.IntN(24) {
			b.WriteString(fragments[r.IntN(len(fragments))])
		}
		text := b.String()
		detectorEquivalent(t, tab, text, "")
		detectorEquivalent(t, tab, text, "password")
		if len(tab.assignmentSpans(text, 0)) > len(originalFind(tab, text, 0, true, false)) {
			overlaps++
		}
	}
	if overlaps == 0 {
		t.Error("no text held an overlapping assignment; the comparison would be vacuous")
	}
}

// TestAssignmentRunsLinear scans long runs in which every key name lies inside
// the value of the one before. Searching again from each of them takes time
// quadratic in the run, minutes for these inputs, so that a regression ends in
// the test timeout.
func TestAssignmentRunsLinear(t *testing.T) {
	t.Parallel()

	for _, unit := range []string{"password=", "signature=", "password=${A:-"} {
		in := strings.Repeat(unit, scanWindow/len(unit)) + " tail"
		if out := Default().Redact(in, FormLog); !strings.HasSuffix(out, "] tail") || strings.Count(out, unit) > 1 {
			t.Errorf("a run of %q is not replaced whole: %d bytes left", unit, len(out))
		}
	}
}
