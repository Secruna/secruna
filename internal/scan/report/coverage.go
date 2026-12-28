// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"slices"

	"github.com/secruna/secruna/pkg/schema"
)

// RuleInfo is a rule of the version and the ASI categories it maps to.
type RuleInfo struct {
	ID  string
	ASI []string
}

// CoverageEntry is one category of coverage (#/$defs/coverage_entry).
type CoverageEntry struct {
	Name             string   `json:"name"`   // OWASP title of the category
	Status           string   `json:"status"` // assessed, partially_assessed, not_assessed
	Findings         int      `json:"findings"`
	Rules            []string `json:"rules"`
	RulesNotAssessed []string `json:"rules_not_assessed"`
	Note             string   `json:"note,omitempty"`
}

// CoverageInput is what Coverage reads.
type CoverageInput struct {
	Version     string // tool version, for the note of FR-1.13
	Rules       []RuleInfo
	Findings    []schema.Finding // reported findings
	NotAssessed []schema.NotAssessed
	Units       []string // ids of the scanned units
	Complete    bool     // run.complete
}

// Coverage computes the ten ASI categories (scan-engine §5.6, FR-1.13).
// A category with no rule is not_assessed with the note "not assessed by
// Scan <version>". A category is assessed only when the run is complete,
// no rule of it has a not_assessed entry and no broader input gap applies;
// it is not_assessed when every rule of it was not assessed
// for every unit (or for the whole run), and partially_assessed otherwise.
func Coverage(in CoverageInput) map[string]CoverageEntry {
	out := make(map[string]CoverageEntry, asiCount)
	for i, title := range asiTitles() {
		id := fmt.Sprintf("ASI%02d", i+1)
		e := categoryCoverage(id, in)
		e.Name = title
		out[id] = e
	}

	return out
}

func categoryCoverage(id string, in CoverageInput) CoverageEntry {
	e := CoverageEntry{Rules: []string{}, RulesNotAssessed: []string{}}

	for _, r := range in.Rules {
		if slices.Contains(r.ASI, id) && !slices.Contains(e.Rules, r.ID) {
			e.Rules = append(e.Rules, r.ID)
		}
	}

	slices.Sort(e.Rules)

	// A finding proves a rule ran, even if the caller omitted its catalogue
	// mapping. Its coverage is unknown; never claim there is no rule for it.
	for _, f := range in.Findings {
		if slices.Contains(f.ASI, id) {
			e.Findings++
			if !slices.Contains(e.Rules, f.RuleID) && !slices.Contains(e.RulesNotAssessed, f.RuleID) {
				e.RulesNotAssessed = append(e.RulesNotAssessed, f.RuleID)
			}
		}
	}

	if len(e.Rules) == 0 {
		e.Status = "not_assessed"
		if e.Findings == 0 {
			e.Note = "not assessed by Scan " + in.Version
		}
		slices.Sort(e.RulesNotAssessed)
		return e
	}

	whole := 0

	for _, r := range e.Rules {
		units := map[string]bool{}
		listed, everywhere := false, false

		for _, na := range in.NotAssessed {
			if na.RuleID == r || na.RuleID == "" && (na.ASI == "" || na.ASI == id) {
				listed = true
				// An unparsed file is a gap, not proof that the entire
				// unit (or run) was unassessed for every applicable rule.
				if na.RuleID != "" || na.Path == "" {
					units[na.Unit] = true
					everywhere = everywhere || na.Unit == ""
				}
			}
		}

		if !listed {
			continue
		}

		e.RulesNotAssessed = append(e.RulesNotAssessed, r)

		if everywhere || len(in.Units) > 0 && !slices.ContainsFunc(in.Units, func(u string) bool { return !units[u] }) {
			whole++
		}
	}

	slices.Sort(e.RulesNotAssessed)
	switch {
	case whole == len(e.Rules):
		e.Status = "not_assessed"
	case len(e.RulesNotAssessed) > 0 || !in.Complete:
		e.Status = "partially_assessed"
	default:
		e.Status = "assessed"
	}

	return e
}

// asiTitles are the titles of ASI01 to ASI10 in the OWASP Top 10 for Agentic
// Applications.
func asiTitles() [asiCount]string {
	return [asiCount]string{
		"Agent Goal Hijack", "Tool Misuse", "Identity & Privilege Abuse", "Agentic Supply Chain Vulnerabilities",
		"Unexpected Code Execution", "Memory & Context Poisoning", "Insecure Inter-Agent Communication",
		"Cascading Failures", "Human-Agent Trust Exploitation", "Rogue Agents",
	}
}
