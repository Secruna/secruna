// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// RenderCodeQuality implements ADR 0028's Code Quality array. Callers must
// pass the returned bytes through SafeWriter before writing them.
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
// the final serialised bytes. JSON/XML encoders provide format escaping.
func ciText(s string) string {
	s = secrets.Redact(s)
	r := []rune(s)
	if len(r) > maxValueChars {
		return string(r[:maxValueChars]) + fmt.Sprintf("…[+%d]", len(r)-maxValueChars)
	}
	return s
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
		p := f.Location.Path
		if strings.HasPrefix(f.Unit, "user") {
			p = strings.TrimPrefix(p, "~/")
		}
		p = strings.TrimPrefix(p, "./")
		if !ids[f.Unit] || p == "" || path.IsAbs(p) || strings.HasPrefix(p, "$") || strings.HasPrefix(p, "~") ||
			(len(p) > 1 && p[1] == ':') || strings.HasPrefix(p, `\`) || slices.Contains(strings.Split(strings.ReplaceAll(p, `\`, "/"), "/"), "..") {
			return nil, nil, fmt.Errorf("%w: CI finding has no unit-relative location", ErrInvalid)
		}
		f.Location.Path = p
	}
	return units, findings, nil
}
