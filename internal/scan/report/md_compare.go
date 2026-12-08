// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// AddComparison adds the section "Changes since <previous>" of a --compare
// run (scan-engine §7.3) to the Markdown report doc, right after Summary.
// Without a comparison member doc is returned as it is. Findings are keyed
// by (unit, fingerprint). A member that does not decode, detail.New that
// does not match the member's new list, a new or changed finding that is
// not among the result's findings, or a report without Summary is
// ErrInvalid and no output. Every value is escaped with md.
func AddComparison(doc []byte, res schema.Result, detail CompareDetail) ([]byte, error) {
	if len(res.Comparison) == 0 {
		return doc, nil
	}

	var c mdComparison
	if json.Unmarshal(res.Comparison, &c) != nil || c.Previous == nil || c.Unchanged == nil {
		return nil, fmt.Errorf("%w: markdown: member comparison does not decode", ErrInvalid)
	}

	if len(detail.New) != len(c.New) {
		return nil, fmt.Errorf("%w: markdown: the new findings do not match the comparison", ErrInvalid)
	}

	byKey := make(map[[2]string]schema.Finding, len(res.Findings))
	for _, f := range res.Findings {
		if _, dup := byKey[[2]string{f.Unit, f.Fingerprint}]; !dup {
			byKey[[2]string{f.Unit, f.Fingerprint}] = f
		}
	}

	var b strings.Builder

	b.WriteString("## Changes since " + md(*c.Previous) + "\n\n")

	counts := [][]string{
		{"New", strconv.Itoa(len(c.New))},
		{"Fixed", strconv.Itoa(len(c.Fixed))},
		{"Severity changed", strconv.Itoa(len(c.Changed))},
		{"Unchanged", strconv.Itoa(*c.Unchanged)},
	}
	if detail.NotAssessed > 0 {
		counts = append(counts, []string{"Not assessed now", strconv.Itoa(detail.NotAssessed)})
	}

	writeTable(&b, []string{"Change", "Findings"}, counts)

	if len(c.New) > 0 {
		rows := make([][]string, 0, len(c.New))
		for i, fp := range c.New {
			f, ok := byKey[[2]string{detail.New[i].Unit, fp}]
			if !ok || detail.New[i].Fingerprint != fp {
				return nil, fmt.Errorf("%w: markdown: a new finding is not in the result", ErrInvalid)
			}

			rows = append(rows, []string{cell(f.Severity), cell(f.RuleID), cell(f.Unit), location(f.Location)})
		}

		b.WriteString("\n### New findings\n\n")
		writeTable(&b, []string{"Severity", "Rule", "Unit", "Location"}, rows)
	}

	if len(c.Fixed) > 0 {
		rows := make([][]string, 0, len(c.Fixed))
		for _, f := range c.Fixed {
			rows = append(rows, []string{cell(f.RuleID), cell(f.Unit), cell(f.Path)})
		}

		b.WriteString("\n### Fixed findings\n\n")
		writeTable(&b, []string{"Rule", "Unit", "Location"}, rows)
	}

	if len(c.Changed) > 0 {
		rows := make([][]string, 0, len(c.Changed))
		for _, ch := range c.Changed {
			f, ok := byKey[[2]string{ch.Unit, ch.Fingerprint}]
			if !ok {
				return nil, fmt.Errorf("%w: markdown: a changed finding is not in the result", ErrInvalid)
			}

			rows = append(rows, []string{cell(f.RuleID), cell(f.Unit), location(f.Location), cell(ch.From), cell(ch.To)})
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

// writeTable writes a Markdown table whose cells are already escaped.
func writeTable(b *strings.Builder, header []string, rows [][]string) {
	b.WriteString("| " + strings.Join(header, " | ") + " |\n|" + strings.Repeat("---|", len(header)) + "\n")

	for _, r := range rows {
		b.WriteString("| " + strings.Join(r, " | ") + " |\n")
	}
}
