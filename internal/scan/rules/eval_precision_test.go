// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

func TestExactNumberOperands(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value int64
		raw   string
		cmp   int
	}{
		{1 << 53, "9007199254740992.1", -1},
		{1<<53 + 1, "9007199254740992.0", 1},
		{1<<53 + 1, "9007199254740993e0", 0},
		{math.MaxInt64, "9223372036854775807.0", 0},
		{math.MaxInt64, "9223372036854775807.1", -1},
		{math.MaxInt64, "9223372036854775806.9", 1},
		{math.MaxInt64, "9223372036854775808.0", -1},
		{math.MinInt64, "-9223372036854775808.0", 0},
		{math.MinInt64, "-9223372036854775808.1", 1},
		{math.MinInt64, "-9223372036854775807.9", -1},
		{0, "-0.00e100000000000000000000", 0},
		{0, "1e-100000000000000000000", -1},
		{0, "-1e-100000000000000000000", 1},
		{1, "1e100000000000000000000", -1},
		{-1, "-1e100000000000000000000", 1},
		{123, "1.2300e+2", 0},
		{123, "12300e-2", 0},
		{1, "0.999999999999999999999999999999", 1},
		{1, "1.000000000000000000000000000001", -1},
		{-1, "-1.000000000000000000000000000001", 1},
		{0, "0.0001", -1},
	} {
		t.Run(fmt.Sprintf("%d/%s", tc.value, tc.raw), func(t *testing.T) {
			for _, op := range []struct {
				name string
				want bool
			}{
				{"equals", tc.cmp == 0},
				{"not_equals", tc.cmp != 0},
				{"in", tc.cmp == 0},
				{"not_in", tc.cmp != 0},
				{"gt", tc.cmp > 0},
				{"gte", tc.cmp >= 0},
				{"lt", tc.cmp < 0},
				{"lte", tc.cmp <= 0},
			} {
				raw := tc.raw
				if op.name == "in" || op.name == "not_in" {
					raw = "[" + raw + "]"
				}
				r := where(t, fmt.Sprintf(`{"path":"/n",%q:%s}`, op.name, raw))
				u := Unit{Nodes: []model.Node{node("k", "n", model.NewInt(tc.value, model.Loc{}))}}
				if got := outcomeTri(Evaluate(r, u).Outcome); got != is(op.want).tri {
					t.Errorf("%s = %s, want %s", op.name, got, is(op.want).tri)
				}
			}
		})
	}
}

func seedExactNumberComparison(f *testing.F) {
	for _, seed := range []int64{0, 1, -1, 1<<53 + 1, math.MinInt64, math.MaxInt64} {
		addEvaluationSeed(f, evaluationFuzzInput{Value: seed, Coefficient: seed, Exponent: 0})
		addEvaluationSeed(f, evaluationFuzzInput{Value: seed, Coefficient: seed, Exponent: 1})
		addEvaluationSeed(f, evaluationFuzzInput{Value: seed, Coefficient: seed, Exponent: -1})
	}
}

func checkExactNumberComparison(t *testing.T, value, coefficient, exponent int64) {
	t.Helper()
	// Bound the oracle's rational allocation independently of the
	// implementation; the table covers unbounded exponent text.
	fraction := exponent % 1000
	if fraction < 0 {
		fraction = -fraction
	}
	raw := fmt.Sprintf("%d.%03de%d", coefficient, fraction, exponent%64)
	rational, ok := new(big.Rat).SetString(raw)
	if !ok {
		t.Fatal("invalid generated number")
	}
	want := new(big.Rat).SetInt64(value).Cmp(rational)
	if got := compareNumber(value, json.Number(raw)); got != want {
		t.Fatalf("compare(%d, %s) = %d, want %d", value, raw, got, want)
	}
}
