// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// MaxPreviousBytes is the largest previous result read by --compare: the
// largest document that validates, so also the largest result a scan writes.
const MaxPreviousBytes = schema.MaxDocumentSize

// codeCompareInvalid is the diagnostic code of a refused previous result.
const codeCompareInvalid = "compare_invalid"

// PreviousError is a previous result that cannot be read or is invalid:
// exit code 2. Its text is fixed and never quotes the file.
type PreviousError struct {
	Reason string
	Err    error // the read error, if any
}

// Error returns the fixed reason.
func (e *PreviousError) Error() string { return codeCompareInvalid + ": " + e.Reason }

// Unwrap returns the read error, if any.
func (e *PreviousError) Unwrap() error { return e.Err }

// Code returns the diagnostic code, compare_invalid.
func (e *PreviousError) Code() string { return codeCompareInvalid }

// ExitCode returns the exit code of a refused previous result, 2.
func (e *PreviousError) ExitCode() int { return 2 }

// Fixed is a previous reported finding that is absent now; keys in lexical
// order.
type Fixed struct {
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
	RuleID      string `json:"rule_id"`
	Unit        string `json:"unit"`
}

// Change is a finding whose severity differs from the previous result.
type Change struct {
	Fingerprint string `json:"fingerprint"`
	From        string `json:"from"`
	To          string `json:"to"`
	Unit        string `json:"unit"`
}

// Comparison is the member comparison of the result (scan-engine §7.3).
// Every list is sorted by (unit, fingerprint).
type Comparison struct {
	Changed   []Change `json:"changed"`
	Fixed     []Fixed  `json:"fixed"`
	New       []string `json:"new"`
	Previous  string   `json:"previous"`
	Unchanged int      `json:"unchanged"`
	// NewFindings are the current findings behind New, in the same order,
	// for --fail-on-new and the Markdown section; not written.
	NewFindings []schema.Finding `json:"-"`
	// NotAssessed are previous reported findings absent now that this run
	// could not assess, so they are not fixed; not written.
	NotAssessed []Fixed `json:"-"`
}

// Current is what the current run found: the reported findings, and every
// other finding it produced but does not report (suppressed, baselined,
// hidden by --min-severity). A finding in Present is never fixed. The rest
// says what the run assessed: a previous finding absent now is fixed only
// if the run is complete, its rule ran on its unit, no NotAssessed entry
// concerns it and no error diagnostic concerns its file.
type Current struct {
	Reported    []schema.Finding
	Present     []schema.Finding
	Complete    bool
	Rules       map[string][]string // the rule ids that ran, by unit id
	NotAssessed []schema.NotAssessed
	Diagnostics []schema.Diagnostic
}

// Coverage is what a run covered, for Mismatches.
type Coverage struct {
	RulesVersion string
	Scope        string
	Units        []string // the ids of the scanned units
}

// ReadPrevious reads a previous result: at most MaxPreviousBytes, a single
// JSON value valid against secruna.scan/v1. Unknown keys are allowed (the
// result is a record schema). Every failure is a *PreviousError.
func ReadPrevious(r io.Reader) (schema.Result, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPreviousBytes+1))
	if err != nil {
		return schema.Result{}, &PreviousError{Reason: "the previous result cannot be read", Err: err}
	}

	if len(data) > MaxPreviousBytes {
		return schema.Result{}, &PreviousError{Reason: "the previous result is too large"}
	}

	invalid := &PreviousError{Reason: "the previous result does not match secruna.scan/v1"}

	dec := json.NewDecoder(bytes.NewReader(data))

	var res schema.Result
	if err := dec.Decode(&res); err != nil || res.Schema != "secruna.scan/v1" {
		return schema.Result{}, invalid // another document is refused before the costly validation
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return schema.Result{}, &PreviousError{Reason: "the previous result has data after its JSON value"}
	}

	if err := schema.Validate(schema.ScanV1, data); err != nil {
		return schema.Result{}, invalid
	}

	seen := make(map[string]bool, len(res.Findings)+len(res.Suppressed))
	duplicate := &PreviousError{Reason: "the previous result has duplicate finding keys"}
	for _, f := range res.Findings {
		k := key(f.Unit, f.Fingerprint)
		if seen[k] {
			return schema.Result{}, duplicate
		}

		seen[k] = true
	}

	for _, s := range res.Suppressed {
		k := key(s.Finding.Unit, s.Finding.Fingerprint)
		if seen[k] {
			return schema.Result{}, duplicate
		}

		seen[k] = true
	}

	return res, nil
}

// Compare compares the current findings with a previous result, keyed by
// (unit, fingerprint): new are current reported findings that the previous
// result neither reported nor suppressed; fixed are previous reported
// findings the current run assessed and did not find at all (the others are
// NotAssessed, never fixed); changed are findings with
// another severity than before; the rest is unchanged. previousName is the
// path of the previous file; its base name labels the comparison when the
// previous run has no start time. Compare does not change its input.
func Compare(prev schema.Result, previousName string, cur Current) Comparison {
	before := make(map[string]schema.Finding, len(prev.Findings)+len(prev.Suppressed))
	for _, s := range prev.Suppressed {
		before[key(s.Finding.Unit, s.Finding.Fingerprint)] = s.Finding
	}

	for _, f := range prev.Findings {
		before[key(f.Unit, f.Fingerprint)] = f
	}

	now := make(map[string]bool, len(cur.Reported)+len(cur.Present))
	for _, f := range slices.Concat(cur.Reported, cur.Present) {
		now[key(f.Unit, f.Fingerprint)] = true
	}

	out := Comparison{Previous: previousLabel(prev, previousName), New: []string{}, Fixed: []Fixed{}, Changed: []Change{}}

	reported := sortedByKey(cur.Reported)
	for _, f := range reported {
		p, ok := before[key(f.Unit, f.Fingerprint)]

		switch {
		case !ok:
			out.New = append(out.New, f.Fingerprint)
			out.NewFindings = append(out.NewFindings, f)
		case p.Severity != f.Severity:
			out.Changed = append(out.Changed, Change{Unit: f.Unit, Fingerprint: f.Fingerprint, From: p.Severity, To: f.Severity})
		default:
			out.Unchanged++
		}
	}

	for _, p := range sortedByKey(prev.Findings) {
		if now[key(p.Unit, p.Fingerprint)] {
			continue
		}

		gone := Fixed{Unit: p.Unit, Fingerprint: p.Fingerprint, RuleID: p.RuleID, Path: p.Location.Path}
		if assessed(cur, p) {
			out.Fixed = append(out.Fixed, gone)
		} else {
			out.NotAssessed = append(out.NotAssessed, gone)
		}
	}

	return out
}

// Mismatches says in which way the previous result covers something else than
// the current run: another rules version, scope or set of units, one fixed
// text each. The comparison still holds, but its new and absent findings can
// come from that difference. The texts never quote the previous result; a
// member that does not decode is a mismatch.
func Mismatches(prev schema.Result, cur Coverage) []string {
	var (
		tool struct {
			RulesVersion string `json:"rules_version"`
		}
		run struct {
			Scope string `json:"scope"`
		}
		units []struct {
			ID string `json:"id"`
		}
		out []string
	)

	if json.Unmarshal(prev.Tool, &tool) != nil || tool.RulesVersion != cur.RulesVersion {
		out = append(out, "the previous result has another rules version: findings can be new or gone because the rules changed")
	}

	if json.Unmarshal(prev.Run, &run) != nil || run.Scope != cur.Scope {
		out = append(out, "the previous result has another --scope")
	}

	err := json.Unmarshal(prev.Units, &units)

	before, now := map[string]bool{}, map[string]bool{}
	for _, u := range units {
		before[u.ID] = true
	}

	added := 0

	for _, id := range cur.Units {
		if !now[id] && !before[id] {
			added++
		}

		now[id] = true
	}

	gone := 0

	for id := range before {
		if !now[id] {
			gone++
		}
	}

	if err != nil || gone+added > 0 {
		out = append(out, fmt.Sprintf("the previous result has another set of units: %d of its units not scanned now, %d scanned now not in it", gone, added))
	}

	return out
}

// assessed reports whether the current run could have found p again: the
// run is complete, p's rule ran on p's unit, no not_assessed entry concerns
// p and no error diagnostic concerns p's unit and file. An empty field of an
// entry or a diagnostic covers every value, so any doubt keeps p unfixed.
func assessed(cur Current, p schema.Finding) bool {
	if !cur.Complete || !slices.Contains(cur.Rules[p.Unit], p.RuleID) {
		return false
	}

	for _, na := range cur.NotAssessed {
		if covers(na.Unit, p.Unit) && covers(na.RuleID, p.RuleID) && covers(na.Path, p.Location.Path) &&
			(na.ASI == "" || slices.Contains(p.ASI, na.ASI)) {
			return false
		}
	}

	for _, d := range cur.Diagnostics {
		if d.Class == "error" && covers(d.Unit, p.Unit) && covers(d.RuleID, p.RuleID) && covers(d.Path, p.Location.Path) {
			return false
		}
	}

	return true
}

// covers reports whether the field of an entry covers v; an empty field
// covers every value.
func covers(field, v string) bool { return field == "" || field == v }

// sortedByKey is a copy of fs sorted by (unit, fingerprint), one finding
// per key.
func sortedByKey(fs []schema.Finding) []schema.Finding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, func(a, b schema.Finding) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Fingerprint, b.Fingerprint))
	})

	return slices.CompactFunc(out, func(a, b schema.Finding) bool { return a.Unit == b.Unit && a.Fingerprint == b.Fingerprint })
}

// previousLabel is the UTC date the previous run started, or the base name
// of its file.
func previousLabel(prev schema.Result, name string) string {
	var run struct {
		StartedAt string `json:"started_at"`
	}

	if json.Unmarshal(prev.Run, &run) == nil {
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", run.StartedAt); err == nil {
			return t.Format("2006-01-02")
		}
	}

	return filepath.Base(filepath.ToSlash(name))
}

// JSON is the comparison member, keys in lexical order.
func (c Comparison) JSON() (json.RawMessage, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("baseline: encode comparison: %w", err)
	}

	return data, nil
}

// FailsOnNew reports whether a new finding counts for --fail-on-new: its
// counts_for_fail_on, as the engine set it for --fail-on, is true. The rule
// of --fail-on is not judged again here. A new finding without
// counts_for_fail_on counts (fail closed).
func FailsOnNew(c Comparison) bool {
	return slices.ContainsFunc(c.NewFindings, func(f schema.Finding) bool {
		return f.CountsForFailOn == nil || *f.CountsForFailOn
	})
}
