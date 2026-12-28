// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// ErrNoUnitPath is the error, together with ErrInvalid, for a finding whose
// file has no path relative to its unit, for example a system settings file.
var ErrNoUnitPath = errors.New("report: the location of a finding is not relative to its unit")

// RenderCodeQuality implements ADR 0028's Code Quality array. Callers must
// pass the returned bytes through SafeWriter before writing them.
// The format holds findings only: an incomplete run and rules that were not
// assessed do not show in it, so an empty array is not a passed scan.
func RenderCodeQuality(res schema.Result) ([]byte, error) {
	_, findings, err := ciInputs(res)
	if err != nil {
		return nil, err
	}
	entries := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		rank, _ := severityRank(f.Severity)
		entries = append(entries, map[string]any{
			"description": ciText(f.Title + ": " + f.Target), "check_name": ciText(f.RuleID),
			"fingerprint": ciText(f.Fingerprint),
			"severity":    []string{"blocker", "critical", "major", "minor", "info"}[rank],
			"location":    map[string]any{"path": ciText(f.Location.Path), "lines": map[string]int{"begin": max(1, f.Location.StartLine)}},
		})
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: codequality encoding", ErrInvalid)
	}
	return append(data, '\n'), nil
}

// ciText redacts before truncation and encoding, including XML where a raw
// late replacement could otherwise introduce markup. SafeWriter still scans
// the final serialised bytes. Display controls use the visible forms of
// scan-engine §6.7; JSON/XML encoders provide syntax escaping separately.
func ciText(s string) string {
	s = secrets.Redact(s)
	var b strings.Builder
	kept, total := 0, 0
	for _, r := range s {
		tok, n := string(r), 1
		if shownAsCode(r) {
			tok = fmt.Sprintf(`\u{%X}`, r)
			n = len(tok) // Visible forms contain only ASCII.
		}
		total += n
		if total <= maxValueChars && kept == total-n {
			b.WriteString(tok)
			kept = total
		}
	}
	if total > kept {
		fmt.Fprintf(&b, "…[+%d]", total-kept)
	}
	return b.String()
}

func ciInputs(res schema.Result) ([]unitJSON, []schema.Finding, error) {
	var units []unitJSON
	if err := json.Unmarshal(res.Units, &units); err != nil || len(units) == 0 {
		return nil, nil, fmt.Errorf("%w: CI unit metadata absent or malformed", ErrInvalid)
	}
	slices.SortFunc(units, func(a, b unitJSON) int { return strings.Compare(a.ID, b.ID) })
	ids := map[string]bool{}
	for _, u := range units {
		if u.ID == "" || ids[u.ID] {
			return nil, nil, fmt.Errorf("%w: CI unit identity", ErrInvalid)
		}
		ids[u.ID] = true
	}
	findings, err := sortedFindings(res.Findings)
	if err != nil {
		return nil, nil, err
	}
	for i := range findings {
		f := &findings[i]
		if f.RuleID == "" || f.Title == "" || f.Fingerprint == "" {
			return nil, nil, fmt.Errorf("%w: CI finding without rule id, title or fingerprint", ErrInvalid)
		}
		p := f.Location.Path
		if f.Unit == "user" || strings.HasPrefix(f.Unit, "user:") {
			p = strings.TrimPrefix(p, "~/")
		}
		p = strings.TrimPrefix(p, "./")
		if !ids[f.Unit] {
			return nil, nil, fmt.Errorf("%w: CI finding of an unknown unit", ErrInvalid)
		}
		if p == "" || path.IsAbs(p) || strings.HasPrefix(p, "$") || strings.HasPrefix(p, "~") ||
			(len(p) > 1 && p[1] == ':') || strings.HasPrefix(p, `\`) || slices.Contains(strings.Split(strings.ReplaceAll(p, `\`, "/"), "/"), "..") {
			return nil, nil, fmt.Errorf("%w: %w", ErrInvalid, ErrNoUnitPath)
		}
		f.Location.Path = p
	}
	return units, findings, nil
}
