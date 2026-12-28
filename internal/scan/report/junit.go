// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string         `xml:"name,attr"`
	Classname string         `xml:"classname,attr"`
	Failures  []junitFailure `xml:"failure"`
	Skipped   *junitSkip     `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

type junitSkip struct {
	Message string `xml:"message,attr"`
}

// RenderJUnit implements ADR 0028's per-unit, per-rule test results. Selected
// contains the rules actually selected for each unit (including rules with
// no findings). Missing selection evidence is skipped, never passed. A
// selection or a not-assessed record of a unit that res does not list is
// ErrInvalid: without its suite the gap would not show.
// A failure follows the severity of the finding alone: a finding that
// counts_for_fail_on leaves out of the exit code (low confidence, or known
// with --fail-on-new) is still a failure here. The caller must send the returned bytes through SafeWriter before writing.
// A secret pattern that only the serialised text forms, across fields that
// are redacted one by one, is ErrLateRedaction and no output: the marker
// SafeWriter would write is raw markup and would break the document.
func RenderJUnit(res schema.Result, selected map[string][]RuleInfo) ([]byte, error) {
	units, findings, err := ciInputs(res)
	if err != nil {
		return nil, err
	}
	known := func(id string) bool {
		return slices.ContainsFunc(units, func(u unitJSON) bool { return u.ID == id })
	}
	for id := range selected {
		if !known(id) {
			return nil, fmt.Errorf("%w: JUnit rule selection of an unknown unit", ErrInvalid)
		}
	}
	for _, na := range res.NotAssessed {
		if na.Unit != "" && !known(na.Unit) {
			return nil, fmt.Errorf("%w: JUnit not-assessed record of an unknown unit", ErrInvalid)
		}
	}
	var run struct {
		Complete bool   `json:"complete"`
		FailOn   string `json:"fail_on"`
	}
	if err := json.Unmarshal(res.Run, &run); err != nil {
		return nil, fmt.Errorf("%w: JUnit run metadata", ErrInvalid)
	}
	threshold, ok := severityRank(run.FailOn)
	if (!ok || run.FailOn == "info") && run.FailOn != "none" {
		return nil, fmt.Errorf("%w: JUnit threshold", ErrInvalid)
	}
	doc := struct {
		XMLName xml.Name     `xml:"testsuites"`
		Suites  []junitSuite `xml:"testsuite"`
	}{}
	for _, u := range units {
		rules := map[string]RuleInfo{}
		for _, r := range selected[u.ID] {
			if r.ID == "" {
				return nil, fmt.Errorf("%w: JUnit rule without id", ErrInvalid)
			}
			rules[r.ID] = r
		}
		for _, f := range findings {
			if f.Unit == u.ID {
				if _, ok := rules[f.RuleID]; !ok {
					rules[f.RuleID] = RuleInfo{ID: f.RuleID, ASI: f.ASI}
				}
			}
		}
		for _, na := range res.NotAssessed {
			if na.RuleID != "" && (na.Unit == "" || na.Unit == u.ID) {
				if _, ok := rules[na.RuleID]; !ok {
					rules[na.RuleID] = RuleInfo{ID: na.RuleID}
				}
			}
		}
		if len(rules) == 0 {
			rules["not_assessed"] = RuleInfo{ID: "not_assessed"}
		}
		suite := junitSuite{Name: ciText(u.ID)}
		for _, id := range slices.Sorted(maps.Keys(rules)) {
			c := junitCase{Name: ciText(id), Classname: ciText(u.ID)}
			for _, f := range findings {
				rank, _ := severityRank(f.Severity)
				if f.Unit == u.ID && f.RuleID == id && run.FailOn != "none" && rank <= threshold {
					c.Failures = append(c.Failures, junitFailure{Message: ciText(f.Title + ": " + f.Target), Text: fmt.Sprintf("%s:%d\n%s", ciText(f.Location.Path), max(1, f.Location.StartLine), ciText(f.Remediation))})
				}
			}
			reason := junitGap(res.NotAssessed, u.ID, rules[id])
			if !run.Complete || reason == "" && !slices.ContainsFunc(selected[u.ID], func(r RuleInfo) bool { return r.ID == id }) {
				reason = "not assessed"
			}
			switch {
			case len(c.Failures) > 0:
				suite.Failures++
			case reason != "":
				c.Skipped = &junitSkip{Message: ciText(reason)}
				suite.Skipped++
			}
			suite.Cases = append(suite.Cases, c)
		}
		suite.Tests = len(suite.Cases)
		doc.Suites = append(doc.Suites, suite)
	}
	data, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: JUnit encoding", ErrInvalid)
	}
	data = append([]byte(xml.Header), append(data, '\n')...)
	if n := len(lateMatches(data, false, "junit")); n > 0 {
		return nil, fmt.Errorf("%w: %d spans in the junit output", ErrLateRedaction, n)
	}
	return data, nil
}

func junitGap(entries []schema.NotAssessed, unit string, rule RuleInfo) string {
	var reasons []string
	for _, na := range entries {
		if na.Unit != "" && na.Unit != unit {
			continue
		}
		if na.RuleID != "" && na.RuleID != rule.ID {
			continue
		}
		if na.RuleID == "" && na.ASI != "" && len(rule.ASI) > 0 && !slices.Contains(rule.ASI, na.ASI) {
			continue
		}
		reason := strings.TrimSpace(na.Reason + " " + na.Detail)
		if reason == "" {
			reason = "not assessed"
		}
		reasons = append(reasons, reason)
	}
	slices.Sort(reasons)
	if len(reasons) > 0 {
		return strings.Join(slices.Compact(reasons), "; ")
	}
	return ""
}
