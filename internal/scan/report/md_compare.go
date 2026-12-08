// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// mdComparison is the comparison member as the Markdown section reads it.
type mdComparison struct {
	Previous  *string  `json:"previous"`
	New       []string `json:"new"`
	Unchanged *int     `json:"unchanged"`
	Fixed     []struct {
		Unit   string `json:"unit"`
		RuleID string `json:"rule_id"`
		Path   string `json:"path"`
	} `json:"fixed"`
	Changed []struct {
		Unit        string `json:"unit"`
		Fingerprint string `json:"fingerprint"`
		From        string `json:"from"`
		To          string `json:"to"`
	} `json:"changed"`
}

// CompareDetail is what the comparison member does not carry: the findings
// behind its new list, in the same order (the member holds fingerprints
// only, and one fingerprint can stand in several units), and the number of
// previous findings absent now that the run could not assess.
type CompareDetail struct {
	New         []schema.Finding
	NotAssessed int
}

// changeView is the comparison of a result, checked and keyed by (unit,
// fingerprint): the findings behind new and changed, with their values not
// yet escaped for any output.
type changeView struct {
	previous    string
	unchanged   int
	notAssessed int
	news        []schema.Finding
	fixed       []schema.Finding // rule id, unit and path only
	changed     []schema.Finding
	from, to    []string // of changed, by index
}

// decodeComparison checks the comparison member of res against detail and
// res.Findings. A member that does not decode, detail.New that does not
// match the member's new list, or a new or changed finding that is not
// among the result's findings is ErrInvalid.
func decodeComparison(res schema.Result, detail CompareDetail, format string) (changeView, error) {
	var c mdComparison
	if json.Unmarshal(res.Comparison, &c) != nil || c.Previous == nil || c.Unchanged == nil {
		return changeView{}, fmt.Errorf("%w: %s: member comparison does not decode", ErrInvalid, format)
	}

	if len(detail.New) != len(c.New) {
		return changeView{}, fmt.Errorf("%w: %s: the new findings do not match the comparison", ErrInvalid, format)
	}

	byKey := make(map[[2]string]schema.Finding, len(res.Findings))
	for _, f := range res.Findings {
		if _, dup := byKey[[2]string{f.Unit, f.Fingerprint}]; !dup {
			byKey[[2]string{f.Unit, f.Fingerprint}] = f
		}
	}

	v := changeView{previous: *c.Previous, unchanged: *c.Unchanged, notAssessed: detail.NotAssessed}

	for i, fp := range c.New {
		f, ok := byKey[[2]string{detail.New[i].Unit, fp}]
		if !ok || detail.New[i].Fingerprint != fp {
			return changeView{}, fmt.Errorf("%w: %s: a new finding is not in the result", ErrInvalid, format)
		}

		v.news = append(v.news, f)
	}

	for _, f := range c.Fixed {
		v.fixed = append(v.fixed, schema.Finding{RuleID: f.RuleID, Unit: f.Unit, Location: schema.Location{Path: f.Path}})
	}

	for _, ch := range c.Changed {
		f, ok := byKey[[2]string{ch.Unit, ch.Fingerprint}]
		if !ok {
			return changeView{}, fmt.Errorf("%w: %s: a changed finding is not in the result", ErrInvalid, format)
		}

		v.changed, v.from, v.to = append(v.changed, f), append(v.from, ch.From), append(v.to, ch.To)
	}

	return v, nil
}

// AddComparison adds the section "Changes since <previous>" of a --compare
// run (scan-engine §7.3) to the Markdown report doc, right after Summary.
// Without a comparison member doc is returned as it is. Findings are keyed
// by (unit, fingerprint). A comparison decodeComparison refuses, or a
// report without Summary, is ErrInvalid and no output. Every value is
// escaped with md.
func AddComparison(doc []byte, res schema.Result, detail CompareDetail) ([]byte, error) {
	if len(res.Comparison) == 0 {
		return doc, nil
	}

	v, err := decodeComparison(res, detail, "markdown")
	if err != nil {
		return nil, err
	}

	var b strings.Builder

	b.WriteString("## Changes since " + md(v.previous) + "\n\n")

	counts := [][]string{
		{"New", strconv.Itoa(len(v.news))},
		{"Fixed", strconv.Itoa(len(v.fixed))},
		{"Severity changed", strconv.Itoa(len(v.changed))},
		{"Unchanged", strconv.Itoa(v.unchanged)},
	}
	if v.notAssessed > 0 {
		counts = append(counts, []string{"Not assessed now", strconv.Itoa(v.notAssessed)})
	}

	writeTable(&b, []string{"Change", "Findings"}, counts)

	if len(v.news) > 0 {
		rows := make([][]string, 0, len(v.news))
		for _, f := range v.news {
			rows = append(rows, []string{cell(f.Severity), cell(f.RuleID), cell(f.Unit), location(f.Location)})
		}

		b.WriteString("\n### New findings\n\n")
		writeTable(&b, []string{"Severity", "Rule", "Unit", "Location"}, rows)
	}

	if len(v.fixed) > 0 {
		rows := make([][]string, 0, len(v.fixed))
		for _, f := range v.fixed {
			rows = append(rows, []string{cell(f.RuleID), cell(f.Unit), cell(f.Location.Path)})
		}

		b.WriteString("\n### Fixed findings\n\n")
		writeTable(&b, []string{"Rule", "Unit", "Location"}, rows)
	}

	if len(v.changed) > 0 {
		rows := make([][]string, 0, len(v.changed))
		for i, f := range v.changed {
			rows = append(rows, []string{cell(f.RuleID), cell(f.Unit), location(f.Location), cell(v.from[i]), cell(v.to[i])})
		}

		b.WriteString("\n### Severity changed\n\n")
		writeTable(&b, []string{"Rule", "Unit", "Location", "From", "To"}, rows)
	}

	// Scanned content is escaped by md, so a line that starts with "## "
	// comes from the template: the first one after Summary ends it.
	_, afterSummary, ok := bytes.Cut(doc, []byte("\n## Summary\n"))
	next := bytes.Index(afterSummary, []byte("\n## "))
	if !ok || next < 0 {
		return nil, fmt.Errorf("%w: markdown: the report has no Summary section", ErrInvalid)
	}

	at := len(doc) - len(afterSummary) + next + 1

	out := make([]byte, 0, len(doc)+b.Len()+1)
	out = append(out, doc[:at]...)
	out = append(out, b.String()+"\n"...)

	return append(out, doc[at:]...), nil
}

// AddComparisonTable adds the block "Changes since <previous>" of a
// --compare run to the end of the terminal table doc: the counts, then one
// line per new, fixed and changed finding, wrapped at opts.Width. Without a
// comparison member doc is returned as it is; a comparison decodeComparison
// refuses is ErrInvalid and no output. Every value passes SanitiseTerminal.
func AddComparisonTable(doc []byte, res schema.Result, detail CompareDetail, opts TableOptions) ([]byte, error) {
	if len(res.Comparison) == 0 {
		return doc, nil
	}

	v, err := decodeComparison(res, detail, "table")
	if err != nil {
		return nil, err
	}

	t := table{width: opts.Width}
	if t.width <= 0 {
		t.width = defaultTableWidth
	}

	t.width = max(t.width, minTableWidth)

	counts := fmt.Sprintf("%d new · %d fixed · %d severity changed · %d unchanged", len(v.news), len(v.fixed), len(v.changed), v.unchanged)
	if v.notAssessed > 0 {
		counts += fmt.Sprintf(" · %d not assessed now", v.notAssessed)
	}

	t.add("", "")
	t.add("Changes   since "+SanitiseTerminal(v.previous)+": "+counts, findingIndent)

	for _, f := range v.news {
		t.add("New       "+strings.ToUpper(SanitiseTerminal(f.Severity))+"  "+termFinding(f), findingIndent)
	}

	for _, f := range v.fixed {
		t.add("Fixed     "+termFinding(f), findingIndent)
	}

	for i, f := range v.changed {
		t.add("Changed   "+termFinding(f)+"  "+SanitiseTerminal(v.from[i])+" → "+SanitiseTerminal(v.to[i]), findingIndent)
	}

	return append(slices.Clip(doc), t.bytes()...), nil
}

// termFinding is the rule id, unit and location of f for the terminal.
func termFinding(f schema.Finding) string {
	loc := SanitiseTerminal(f.Location.Path)
	if f.Location.StartLine > 0 {
		loc += ":" + strconv.Itoa(f.Location.StartLine)
	}

	return SanitiseTerminal(f.RuleID) + "  " + SanitiseTerminal(f.Unit) + "  " + loc
}

// writeTable writes a Markdown table whose cells are already escaped.
func writeTable(b *strings.Builder, header []string, rows [][]string) {
	b.WriteString("| " + strings.Join(header, " | ") + " |\n|" + strings.Repeat("---|", len(header)) + "\n")

	for _, r := range rows {
		b.WriteString("| " + strings.Join(r, " | ") + " |\n")
	}
}
