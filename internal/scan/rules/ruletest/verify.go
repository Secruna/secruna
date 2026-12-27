// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// unitDir is the unit root's base name, so the unit id is stable.
const unitDir = "acme-app"

// Case is one co-located test case of a rule.
type Case struct {
	Rule *rules.Rule
	Test rules.Test
	// Dir is the case directory <rules dir>/<rule id>.tests/<case>.
	Dir string
	// Seed is the case path relative to the rules directory, with /; it
	// seeds the synthetic secrets.
	Seed string
}

// NewCase returns the case tc of rule r under the rules directory rulesDir.
func NewCase(rulesDir string, r *rules.Rule, tc rules.Test) Case {
	c := Case{Rule: r, Test: tc}
	if r != nil {
		c.Seed = r.ID + ".tests/" + tc.Case
		c.Dir = filepath.Join(rulesDir, r.ID+".tests", tc.Case)
	}
	return c
}

// Verify scans the case under workDir and compares the findings with
// expected.json. It fails on any unexpected not_assessed record, a kind mismatch, or an
// expanded value in the findings. It returns the expanded values.
func Verify(ctx context.Context, set []*rules.Rule, c Case, workDir string) (_ []string, err error) {
	if c.Rule == nil {
		return nil, errNoRule
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("ruletest: %s/%s: %w", c.Rule.ID, c.Test.Case, err)
		}
	}()
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		return nil, err
	}
	ruleSet := []*rules.Rule{c.Rule}
	for _, id := range cfg.Rules {
		i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("case.yaml: rules names an unknown rule %q", id)
		}
		ruleSet = append(ruleSet, set[i])
	}
	selected, err := selectPlans(ruleSet, nil)
	if err != nil {
		return nil, err
	}
	values, err := materialise(c.Dir, c.Seed, workDir, cfg)
	if err != nil {
		return nil, err
	}
	want, err := readExpected(c.Dir)
	if err != nil {
		return nil, err
	}
	units, err := scanUnits(ctx, workDir, cfg)
	if err != nil {
		return nil, err
	}
	finals, na, err := evaluate(ctx, selected, units)
	if err != nil {
		return nil, err
	}
	if err := checkNotAssessed(na, cfg.ExpectedNotAssessed); err != nil {
		return nil, err
	}
	if err := checkSubjects(c.Rule, units); err != nil {
		return nil, err
	}
	var got []any
	rendered, err := json.Marshal(finals)
	if err == nil {
		err = json.Unmarshal(rendered, &got)
	}
	if err != nil {
		return nil, fmt.Errorf("render findings: %w", err)
	}
	if err := CheckRedaction(rendered, values); err != nil {
		return nil, err
	}
	sortFindings(got)
	if err := compare(c, want, got); err != nil {
		return nil, err
	}
	return values, nil
}

// builtinPlans compiles the built-in rules once per process: every case
// needs them, and compiling them for each case made the rule suites exceed
// the test timeout under -race. Plans are not changed by evaluation (the
// runner shares them between units), so the cases can share them too.
var builtinPlans = sync.OnceValues(func() ([]*rules.Plan, error) { //nolint:gochecknoglobals // embedded rules, compiled once, read-only
	return rules.LoadPlans(nil, rules.BuiltinRegistry())
})

// CheckLoaded fails unless r is a built-in rule whose file passed the
// load-time checks (scan-engine §4.15) and compiled to a plan. It shares the
// plans that Verify evaluates.
func CheckLoaded(r *rules.Rule) error {
	if r == nil {
		return errNoRule
	}
	_, err := selectPlans([]*rules.Rule{r}, nil)
	return err
}

// selectPlans returns the built-in plan of each rule of rs, then of each
// other rule id in ids. The harness evaluates plans (match.branches and joins
// need them), and a plan is compiled from the rule file, so a rule of rs that
// is not built in, or that differs from its built-in plan (a rule changed in
// memory), is refused: testing the built-in rule in its place would pass
// silently.
func selectPlans(rs []*rules.Rule, ids []string) ([]*rules.Plan, error) {
	plans, err := builtinPlans()
	if err != nil {
		return nil, fmt.Errorf("built-in plans: %w", err)
	}
	out := make([]*rules.Plan, 0, len(rs)+len(ids))
	for _, r := range rs {
		i := slices.IndexFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == r.ID })
		switch {
		case i < 0:
			return nil, fmt.Errorf("rule %s has no built-in plan", r.ID)
		case !reflect.DeepEqual(plans[i].Rule, r):
			return nil, fmt.Errorf("rule %s differs from its built-in plan, which the harness would evaluate instead", r.ID)
		}
		out = append(out, plans[i])
	}
	for _, p := range plans {
		if slices.Contains(ids, p.Rule.ID) && !slices.ContainsFunc(rs, func(r *rules.Rule) bool { return r.ID == p.Rule.ID }) {
			out = append(out, p)
		}
	}
	return out, nil
}

// checkNotAssessed fails unless the not_assessed records are exactly the
// expected ones: an unexpected record means "no finding" is not a result,
// and an expected record that the scan does not yield means the case does
// not test what it says.
func checkNotAssessed(got, want []string) error {
	got, want = slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))
	switch {
	case slices.Equal(got, want):
		return nil
	case len(want) == 0:
		return fmt.Errorf("not assessed, so no finding is not a result: %s", strings.Join(got, "; "))
	}
	return fmt.Errorf("not assessed records [%s], want expected_not_assessed [%s]", strings.Join(got, "; "), strings.Join(want, "; "))
}

// checkSubjects fails when no unit has a node of the subject kinds of the
// rule, of its branches or of its detector, so that a case that yields
// nothing cannot pass vacuously. A rule that names no subject kind fails too:
// the guard cannot run for it, and a skipped guard is not a pass.
func checkSubjects(r *rules.Rule, units []caseUnit) error {
	var kinds []string
	if d, ok := rules.BuiltinDetectors().Lookup(r.Match.Detector); ok {
		kinds = d.Kinds()
	}
	if r.Match.Selector != nil {
		kinds = r.Match.Subject.Kind.Values
	}
	for _, b := range r.Match.Branches {
		kinds = append(kinds, b.Subject.Kind.Values...)
	}
	if len(kinds) == 0 {
		return errors.New("the rule names no subject kind, so the runner cannot tell a vacuous case from a real one")
	}
	for _, cu := range units {
		if slices.ContainsFunc(cu.unit.Nodes, func(n model.Node) bool { return slices.Contains(kinds, n.Kind) }) {
			return nil
		}
	}
	return fmt.Errorf("the case yields no %s node, so the scan tested nothing", strings.Join(slices.Compact(slices.Sorted(slices.Values(kinds))), "/"))
}

// readExpected reads expected.json: a JSON array of finding subsets, each
// naming its rule_id. null is no array and an object without a rule matches
// any finding, so both are refused: they would assert less than they show.
func readExpected(dir string) ([]any, error) {
	data, err := readFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		return nil, fmt.Errorf("expected.json: %w", err)
	}
	var want []any
	if err := json.Unmarshal(data, &want); err != nil {
		return nil, fmt.Errorf("expected.json is not a JSON array: %w", err)
	}
	if want == nil {
		return nil, errors.New("expected.json is not a JSON array; write [] for no finding")
	}
	for i, w := range want {
		m, _ := w.(map[string]any)
		if id, _ := m["rule_id"].(string); id == "" {
			return nil, fmt.Errorf("expected.json: finding %d names no rule_id", i+1)
		}
	}
	return want, nil
}

// compare checks the kind of the case, then each finding against its subset.
func compare(c Case, want, got []any) error {
	ofRule := 0
	for _, g := range got {
		if field(g, "rule_id") == c.Rule.ID {
			ofRule++
		}
	}
	switch c.Test.Kind {
	case KindTruePositive:
		if len(want) == 0 || ofRule == 0 {
			return fmt.Errorf("true_positive case has no finding: %d expected, %d of %s", len(want), ofRule, c.Rule.ID)
		}
	case KindTrueNegative:
		if len(want) > 0 || ofRule > 0 {
			return fmt.Errorf("true_negative case has %d expected and %d actual findings of %s, want none", len(want), ofRule, c.Rule.ID)
		}
	default:
		return fmt.Errorf("unknown kind %q", c.Test.Kind)
	}
	if len(got) != len(want) {
		return fmt.Errorf("scan yields %d findings, want %d", len(got), len(want))
	}
	var errs []error
	for i := range want {
		errs = append(errs, subset(want[i], got[i], fmt.Sprintf("finding %d", i+1)))
	}
	return errors.Join(errs...)
}

// absentKey is the member of an expected object that lists the members the
// finding's object must not have.
const absentKey = "$absent"

// checkAbsent fails when got has a member that list, the value of absentKey,
// names. A list that names nothing is refused: it would assert nothing.
func checkAbsent(list any, got map[string]any, at string) error {
	names, ok := list.([]any)
	if !ok || len(names) == 0 {
		return fmt.Errorf("%s.%s: not a list of member names", at, absentKey)
	}
	var errs []error
	for _, n := range names {
		name, ok := n.(string)
		if !ok {
			return fmt.Errorf("%s.%s: not a list of member names", at, absentKey)
		}
		if _, present := got[name]; present {
			errs = append(errs, fmt.Errorf("%s.%s: present, want absent", at, name))
		}
	}
	return errors.Join(errs...)
}

// subset reports where got differs from want: objects member by member
// (absentKey names members that got must not have), arrays and scalars
// exactly.
func subset(want, got any, at string) error {
	wm, ok := want.(map[string]any)
	if !ok {
		if reflect.DeepEqual(want, got) {
			return nil
		}
		w, _ := json.Marshal(want)
		g, _ := json.Marshal(got)
		return fmt.Errorf("%s: got %s, want %s", at, g, w)
	}
	gm, ok := got.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: not an object", at)
	}
	var errs []error
	for _, k := range slices.Sorted(maps.Keys(wm)) {
		if k == absentKey {
			errs = append(errs, checkAbsent(wm[k], gm, at))
			continue
		}
		g, present := gm[k]
		if !present {
			errs = append(errs, fmt.Errorf("%s.%s: missing", at, k))
			continue
		}
		errs = append(errs, subset(wm[k], g, at+"."+k))
	}
	return errors.Join(errs...)
}

// sortFindings orders findings by rule, path, line, column and key.
func sortFindings(fs []any) {
	slices.SortStableFunc(fs, func(a, b any) int {
		return cmp.Or(
			cmp.Compare(field(a, "rule_id"), field(b, "rule_id")),
			cmp.Compare(field(a, "location", "path"), field(b, "location", "path")),
			cmp.Compare(field(a, "location", "start_line"), field(b, "location", "start_line")),
			cmp.Compare(field(a, "location", "start_column"), field(b, "location", "start_column")),
			cmp.Compare(field(a, "location", "key"), field(b, "location", "key")),
		)
	})
}

// field returns the member at the path as text, "" when absent.
func field(v any, path ...string) string {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[k]
	}
	switch x := v.(type) {
	case nil:
		return ""
	case float64:
		return fmt.Sprintf("%012.0f", x)
	default:
		return fmt.Sprint(x)
	}
}

// CheckRedaction fails when rendered (the findings as JSON) contains one of
// the expanded values. The error never carries the value.
func CheckRedaction(rendered []byte, values []string) error {
	for i, v := range values {
		if v != "" && bytes.Contains(rendered, []byte(v)) {
			return fmt.Errorf("redaction: the findings contain expanded secret value #%d", i+1)
		}
	}
	return nil
}

// CheckAbsent fails when a file of fsys contains an expanded value. The error
// names the files, never the value.
func CheckAbsent(fsys fs.FS, values []string) error {
	var hits []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(values, func(v string) bool { return v != "" && bytes.Contains(data, []byte(v)) }) {
			hits = append(hits, p)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("ruletest: walk fixtures: %w", err)
	}
	if len(hits) > 0 {
		return fmt.Errorf("ruletest: expanded secret value found in %s", strings.Join(hits, ", "))
	}
	return nil
}
