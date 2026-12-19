// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
	builtin "github.com/secruna/secruna/rules"
)

// Check names one load-time check of scan-engine §4.15.
type Check string

// The load-time checks, in the order of scan-engine §4.15. CheckSchema is
// a fault of secruna.rule/v1 itself, before the checks.
const (
	CheckSchema              Check = "schema"
	CheckUniqueID            Check = "unique_id"
	CheckASI                 Check = "asi_non_empty"
	CheckRE2                 Check = "re2_pattern"
	CheckInList              Check = "in_list_exists"
	CheckDetector            Check = "detector_params"
	CheckLetRef              Check = "let_backward"
	CheckCapture             Check = "evidence_capture"
	CheckTemplate            Check = "template_field"
	CheckDiscriminatorSecret Check = "discriminator_secret" //nolint:gosec // G101: a check name, not a credential
	CheckUpload              Check = "upload_forbidden"
	CheckCombinedWith        Check = "combined_with_rule"
	CheckTarget              Check = "target_block"
)

// Checks returns the checks of scan-engine §4.15 in document order.
func Checks() []Check {
	return []Check{
		CheckUniqueID, CheckASI, CheckRE2, CheckInList, CheckDetector, CheckLetRef, CheckCapture,
		CheckTemplate, CheckDiscriminatorSecret, CheckUpload, CheckCombinedWith, CheckTarget,
	}
}

// ValidationError is one rule file that fails one load-time check. It names
// the file, the rule id when the file decoded, and the check; it carries no
// part of the file's content (SEC-4).
type ValidationError struct {
	File  string
	Rule  string
	Check Check
	Err   error
}

// Error names the file, the rule and the check.
func (e *ValidationError) Error() string {
	s := "rules: " + e.File
	if e.Rule != "" {
		s += ": " + e.Rule
	}
	s += ": load check " + string(e.Check) + " failed"
	if e.Err != nil {
		s += ": " + e.Err.Error() // errors of Compile carry no file content (SEC-4)
	}
	return s
}

// Unwrap returns the underlying error, such as ErrPattern or a
// *schema.ValidationError.
func (e *ValidationError) Unwrap() error { return e.Err }

// Registry is what the load-time checks look up: the names of the data lists
// (in_list) and the detectors, each with the check of its params. A name
// that is not here fails its check.
type Registry struct {
	Lists     []string
	Detectors map[string]func(params map[string]any) error
}

// BuiltinRegistry returns the data lists and detectors of this binary.
func BuiltinRegistry() Registry { return BuiltinDetectors().Registry(BuiltinLists()) }

var (
	errNoRules     = errors.New("rules: no rule file")
	errYMLRuleFile = errors.New("rules: a rule file must be named *.yaml, not *.yml")
)

// LoadPlans compiles every *.yaml file at the root of fsys (nil: the
// embedded built-in rules) and validates the set with the checks of
// scan-engine §4.15. It returns the plans in rule-id order only when every
// file passes every check; otherwise no plan and every *ValidationError,
// joined, in file order and then set order. No partial set is returned.
// A *.yml file at the root, which would otherwise not be read, and a set
// with no rule file are errors. Subdirectories hold co-located test cases
// (scan-engine §4.14) and are not read.
func LoadPlans(fsys fs.FS, reg Registry) ([]*Plan, error) {
	if fsys == nil {
		fsys = builtin.Files
	}
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, fmt.Errorf("rules: list rule files: %w", err)
	}
	if yml, _ := fs.Glob(fsys, "*.yml"); len(yml) > 0 {
		return nil, fmt.Errorf("%w: %s", errYMLRuleFile, yml[0])
	}
	if len(names) == 0 {
		return nil, errNoRules
	}
	var (
		plans []*Plan
		errs  []error
		file  = map[*Plan]string{}
	)
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("rules: read %s: %w", name, err)
		}
		p, err := Compile(data)
		if err != nil {
			errs = append(errs, &ValidationError{File: name, Check: compileCheck(err), Err: err})
			continue
		}
		file[p] = name
		plans = append(plans, p)
		for _, c := range checkRule(p.Rule, reg) {
			errs = append(errs, &ValidationError{File: name, Rule: p.Rule.ID, Check: c})
		}
	}
	slices.SortStableFunc(plans, func(a, b *Plan) int { return strings.Compare(a.Rule.ID, b.Rule.ID) })
	ids := map[string]bool{}
	for i, p := range plans {
		if i > 0 && plans[i-1].Rule.ID == p.Rule.ID {
			errs = append(errs, &ValidationError{File: file[p], Rule: p.Rule.ID, Check: CheckUniqueID})
		}
		ids[p.Rule.ID] = true
	}
	for _, p := range plans {
		for _, c := range p.Rule.Severity.CombinedWith {
			if !ids[c.Rule] {
				errs = append(errs, &ValidationError{File: file[p], Rule: p.Rule.ID, Check: CheckCombinedWith})
				break
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return plans, nil
}

// compileCheck names the check of an error of Compile.
func compileCheck(err error) Check {
	var se *schema.ValidationError
	switch {
	case errors.Is(err, ErrPattern):
		return CheckRE2
	case errors.Is(err, ErrLetRef):
		return CheckLetRef
	case errors.As(err, &se) && slices.ContainsFunc(se.Problems, func(p schema.Problem) bool {
		return p.Pointer == "/asi" && p.Keyword == "minItems"
	}):
		return CheckASI // an empty asi; any other fault of asi is a schema fault
	}
	return CheckSchema
}

// templateField matches {{name}} and {{name.member}}; group 1 is name.
var templateField = regexp.MustCompile(`\{\{\s*([^}.\s]*)[^}]*\}\}`)

// idBlocks maps the hundreds digit of an SCN id to its target (catalogue §1).
func idBlocks() map[byte]string {
	return map[byte]string{
		'1': "claude-code", '2': "cursor", '3': "codex", '4': "copilot", '5': "mcp", '6': "gha", '7': "repo",
	}
}

// checkRule makes the checks of one rule that do not need the other rules
// (Compile has made the schema, RE2 and let checks). It returns the failed
// checks in the order of Checks.
func checkRule(r *Rule, reg Registry) []Check {
	var failed []Check
	fail := func(c Check, bad bool) {
		if bad && !slices.Contains(failed, c) {
			failed = append(failed, c)
		}
	}
	fail(CheckASI, len(r.ASI) == 0) // the schema refuses it first; kept so the check holds without it

	captures := map[string]bool{}
	walkConditions(r, func(c *Condition, binds bool) {
		if c.InList != nil {
			var name string
			fail(CheckInList, json.Unmarshal(c.InList, &name) != nil || !slices.Contains(reg.Lists, name))
		}
		if c.Capture != "" && binds {
			captures[c.Capture] = true
		}
	})

	if r.Match.Detector != "" {
		params := map[string]any{}
		check, ok := reg.Detectors[r.Match.Detector]
		bad := !ok
		if len(bytes.TrimSpace(r.Match.Params)) > 0 && json.Unmarshal(r.Match.Params, &params) != nil {
			bad = true
		}
		fail(CheckDetector, bad || check(params) != nil)
	}

	evidence := r.Report.Evidence
	for _, name := range slices.Sorted(maps.Keys(evidence)) {
		def := evidence[name]
		kind, arg, _ := strings.Cut(def.From, ":")
		fail(CheckCapture, kind == "capture" && !captures[arg])
		fn := cmp.Or(def.Fn, "none")
		raw := fn == "none" && (kind == "value" || kind == "capture")
		// An absent upload is false, the schema default (TestUploadDefaultsToFalse).
		fail(CheckUpload, def.Upload != nil && *def.Upload && (fn == "redact" || fn == "secret_summary" || raw))
	}

	templates := []string{r.Report.Message}
	var discriminator []string
	if fp := r.Report.Fingerprint; fp != nil && fp.Discriminator != nil {
		templates = append(templates, *fp.Discriminator)
		for _, m := range templateField.FindAllStringSubmatch(*fp.Discriminator, -1) {
			discriminator = append(discriminator, m[1])
		}
	}
	for _, t := range templates {
		for _, m := range templateField.FindAllStringSubmatch(t, -1) {
			_, ok := evidence[m[1]]
			fail(CheckTemplate, !ok)
		}
	}
	for _, name := range discriminator {
		def, ok := evidence[name]
		fail(CheckDiscriminatorSecret, ok && def.Fn == "secret_summary")
	}

	if rest, scn := strings.CutPrefix(r.ID, "SCN-"); scn {
		target, ok := "", false
		if len(rest) == 3 {
			target, ok = idBlocks()[rest[0]]
		}
		// SCN-641 to SCN-649 mirror the GitHub Actions family for Bitbucket
		// Pipelines (catalogue §4.9).
		if len(rest) == 3 && rest[:2] == "64" && rest[2] != '0' {
			target = bitbucketPlatform
		}
		// SCN-621 to SCN-629 mirror it for GitLab CI.
		if len(rest) == 3 && rest[:2] == "62" && rest[2] != '0' {
			target = gitlabPlatform
		}
		// SCN-631 to SCN-639 mirror it for Azure Pipelines.
		if len(rest) == 3 && rest[:2] == "63" && rest[2] != '0' {
			target = azurePlatform
		}
		// SCN-651 to SCN-659 mirror it for CircleCI.
		if len(rest) == 3 && rest[:2] == "65" && rest[2] != '0' {
			target = circleciPlatform
		}
		// SCN-631 to SCN-639 mirror it for Azure Pipelines.
		if len(rest) == 3 && rest[:2] == "63" && rest[2] != '0' {
			target = azurePlatform
		}
		fail(CheckTarget, !ok || target != r.Target)
	}
	slices.SortStableFunc(failed, func(a, b Check) int {
		return slices.Index(Checks(), a) - slices.Index(Checks(), b)
	})
	return failed
}

// walkConditions calls f for every condition of the rule: the lets and where
// of every selector, the where of every join inside them, and the when of
// every severity case. binds reports whether the evaluator binds a capture
// of the condition for a hit: only in the lets and where of a selector, and
// not under none_of (true only when its conditions are not), in the where of
// a join (evaluated without captures) or in a severity case. The nested
// fields walked are every condition field of Condition and UnitQuery
// (TestWalkConditionsCoversNestedFields).
func walkConditions(r *Rule, f func(c *Condition, binds bool)) {
	type item struct {
		c     *Condition
		binds bool
	}
	var stack []item
	sels := []*Selector{r.Match.Selector}
	for i := range r.Match.Branches {
		sels = append(sels, &r.Match.Branches[i].Selector)
	}
	for _, s := range sels {
		if s == nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(s.Let)) {
			c := s.Let[name]
			stack = append(stack, item{&c, true})
		}
		stack = append(stack, item{s.Where, true})
	}
	for i := range r.Severity.Cases {
		stack = append(stack, item{&r.Severity.Cases[i].When, false})
	}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		c := it.c
		if c == nil {
			continue
		}
		f(c, it.binds)
		for _, q := range []*UnitQuery{c.UnitHas, c.UnitLacks} {
			if q != nil {
				stack = append(stack, item{q.Where, false})
			}
		}
		for _, cs := range [][]Condition{c.AllOf, c.AnyOf} {
			for i := range cs {
				stack = append(stack, item{&cs[i], it.binds})
			}
		}
		for i := range c.NoneOf {
			stack = append(stack, item{&c.NoneOf[i], false})
		}
	}
}
