// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/pkg/schema"
)

// propTables are the value tables of the property test. The oracle tables
// say by hand which glob matches which value, so that the test does not
// reuse the matcher.
type propTables struct {
	rules, paths, fps, units      []string
	ruleGlobs, pathGlobs          map[string][]string
	entryFPs, entryUnits, expires []string
	applies                       map[string]bool // expires value -> applies on today
}

func newPropTables() propTables {
	rules := []string{"SCN-501", "SCN-502", "SCN-610", "GHA-101"}
	paths := []string{"a/x.json", "a/b/y.json", "b/x.json", ".claude/settings.json"}

	return propTables{
		rules: rules, paths: paths, units: []string{"u1", "u2"},
		fps: []string{fpA, fpB, "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
		ruleGlobs: map[string][]string{
			"SCN-501": {"SCN-501"},
			"SCN-5*":  {"SCN-501", "SCN-502"},
			"SCN-50?": {"SCN-501", "SCN-502"},
			"SCN-6*":  {"SCN-610"},
			"*":       rules,
		},
		pathGlobs: map[string][]string{
			"":          paths,
			"a/**":      {"a/x.json", "a/b/y.json"},
			"a/*.json":  {"a/x.json"},
			"**/x.json": {"a/x.json", "b/x.json"},
			"b/x.json":  {"b/x.json"},
			"**":        paths,
		},
		entryFPs:   []string{"", fpA, fpB},
		entryUnits: []string{"", "u1", "u2"},
		expires:    []string{"", "2026-11-24", "2026-11-25", "2026-12-31"},
		applies:    map[string]bool{"": true, "2026-11-24": false, "2026-11-25": true, "2026-12-31": true},
	}
}

type propEntry struct{ rule, path, fp, unit, expires string }

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func keys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

// oracle says whether the entry matches the finding on every field it gives.
func (e propEntry) oracle(tb propTables, f schema.Finding) bool {
	return tb.applies[e.expires] && slices.Contains(tb.ruleGlobs[e.rule], f.RuleID) &&
		slices.Contains(tb.pathGlobs[e.path], f.Location.Path) &&
		(e.fp == "" || e.fp == f.Fingerprint) && (e.unit == "" || e.unit == f.Unit)
}

func (e propEntry) yaml() string {
	var sb strings.Builder

	_, _ = fmt.Fprintf(&sb, "  - rule: %q\n    reason: %s\n", e.rule, reason)
	for _, kv := range [][2]string{{"path", e.path}, {"fingerprint", e.fp}, {"unit", e.unit}, {"expires", e.expires}} {
		if kv[1] != "" {
			_, _ = fmt.Fprintf(&sb, "    %s: %q\n", kv[0], kv[1])
		}
	}

	return sb.String()
}

// TestSuppressionProperty: for random entries and findings, a finding is
// suppressed if and only if some non-expired entry matches on every field it
// gives (AND within an entry, OR across entries), every finding ends in
// exactly one of findings and suppressed, and the entry listed with a
// suppressed finding is one that matches it.
func TestSuppressionProperty(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(63, 1)) //nolint:gosec // G404: a fixed seed makes the property test reproducible
	tb := newPropTables()
	rules, paths := keys(tb.ruleGlobs), keys(tb.pathGlobs)

	for iter := range 3000 {
		var (
			es   = make([]propEntry, r.IntN(5))
			yaml = head
			fs   = make([]schema.Finding, r.IntN(6))
		)

		for i := range es {
			es[i] = propEntry{pick(r, rules), pick(r, paths), pick(r, tb.entryFPs), pick(r, tb.entryUnits), pick(r, tb.expires)}
			yaml += es[i].yaml()
		}

		if len(es) == 0 {
			yaml = "schema: secruna.scan-config/v1\n"
		}

		for i := range fs {
			fs[i] = finding(pick(r, tb.rules), pick(r, tb.paths), pick(r, tb.fps), pick(r, tb.units))
			fs[i].ID = fmt.Sprintf("f_%012x", i)
		}

		entries, err := baseline.Load(baseline.Files{Repo: []byte(yaml)})
		if err != nil {
			t.Fatalf("iteration %d: Load: %v\n%s", iter, err, yaml)
		}

		out := mustApply(t, fs, entries, today)

		where := map[string]int{}
		for _, f := range out.Findings {
			where[f.ID]++
		}

		for _, s := range out.Suppressed {
			where[s.Finding.ID] += 10

			matched := false
			for _, e := range es {
				if e.oracle(tb, s.Finding) && e.rule == s.Suppression.Rule && e.path == s.Suppression.Path &&
					e.fp == s.Suppression.Fingerprint && e.unit == s.Suppression.Unit && e.expires == s.Suppression.Expires {
					matched = true
				}
			}

			if !matched {
				t.Fatalf("iteration %d: %s suppressed by %+v, which does not match it\n%s", iter, s.Finding.ID, s.Suppression, yaml)
			}
		}

		for _, f := range fs {
			want := 1
			for _, e := range es {
				if e.oracle(tb, f) {
					want = 10
				}
			}

			if where[f.ID] != want {
				t.Fatalf("iteration %d: finding %+v placed %d, want %d (1 kept, 10 suppressed)\n%s", iter, f, where[f.ID], want, yaml)
			}
		}
	}
}
