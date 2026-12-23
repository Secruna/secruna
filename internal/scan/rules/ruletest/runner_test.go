// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestBuiltinRunnerReuse(t *testing.T) {
	want, err := builtinRunner()
	if err != nil {
		t.Fatal(err)
	}
	// Each fixture must reuse compilation, without sharing cancellation or
	// results. Distinct unit IDs expose cross-call result contamination.
	for i := range 4 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			got, err := builtinRunner()
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatal("fixture runner recompiled the built-in rules")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			units := []rules.RunUnit{{ID: fmt.Sprintf("unit-%d", i)}}
			cancelled, err := got.Run(ctx, units)
			if err != nil || len(cancelled.Hits) != 0 || len(cancelled.NotAssessed) == 0 {
				t.Fatalf("cancelled run: hits=%d not assessed=%d err=%v", len(cancelled.Hits), len(cancelled.NotAssessed), err)
			}
			for _, record := range cancelled.NotAssessed {
				if record.Unit != units[0].ID || record.Reason != "rule_skipped" {
					t.Fatalf("unexpected cancellation record: %+v", record)
				}
			}
			first, err := got.Run(t.Context(), units)
			if err != nil {
				t.Fatal(err)
			}
			second, err := got.Run(t.Context(), units)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(first, second); diff != "" {
				t.Fatalf("repeated run (-first +second):\n%s", diff)
			}
			if cmp.Equal(first, cancelled) {
				t.Fatal("cancellation leaked into a later run")
			}
		})
	}
}
