// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// aggregateRow is what the aggregate tests compare of a finding.
type aggregateRow struct {
	Path    string
	Related []string
	Paths   []string `json:"unprotected_paths"`
	Kind    []string `json:"kind"`
}

// scanAggregate scans a repository whose .claude/settings.json and .mcp.json
// no code owner covers with r alone, and returns its findings by path.
func scanAggregate(t *testing.T, r *rules.Rule) []aggregateRow {
	t.Helper()
	repo := writeRepo(t, map[string]string{
		".github/CODEOWNERS":    "/src/ @acme/dev\n",
		".claude/settings.json": "{}\n",
		".mcp.json":             "{\"mcpServers\": {}}\n",
	})
	got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{r}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.NotAssessed) != 0 {
		t.Errorf("not assessed = %+v, want none", got.NotAssessed)
	}
	var rows []aggregateRow
	for _, f := range got.Findings {
		var row aggregateRow
		if err := json.Unmarshal(f.Evidence, &row); err != nil {
			t.Fatal(err)
		}
		row.Path = f.Location.Path
		for _, l := range f.RelatedLocations {
			row.Related = append(row.Related, l.Path)
		}
		rows = append(rows, row)
	}
	return rows
}

// TestScanAggregateSameNodeTwoBranches: two branches of a rule with a
// requires block that match the same node are one hit of the first branch in
// file order (scan-engine §4.3 step 5), so the unit finding lists each path
// once, as the rule-test harness does.
func TestScanAggregateSameNodeTwoBranches(t *testing.T) {
	r := builtinRule(t, "SCN-704")
	again := r.Match.Branches[0]
	again.Name = "again"
	r.Match.Branches = append(slices.Clone(r.Match.Branches), again)

	want := []aggregateRow{{
		Path: ".claude/settings.json", Related: []string{".mcp.json"},
		Paths: []string{".claude/settings.json", ".mcp.json"}, Kind: []string{"file", "file"},
	}}
	if diff := cmp.Diff(want, scanAggregate(t, r)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// TestScanAggregateFileAndSubject: a rule with a requires block and
// aggregate file or subject gives one finding per file or node with evidence
// lists; it is not skipped.
func TestScanAggregateFileAndSubject(t *testing.T) {
	want := []aggregateRow{
		{Path: ".claude/settings.json", Paths: []string{".claude/settings.json"}, Kind: []string{"file"}},
		{Path: ".mcp.json", Paths: []string{".mcp.json"}, Kind: []string{"file"}},
	}
	for _, aggregate := range []string{"file", "subject"} {
		t.Run(aggregate, func(t *testing.T) {
			r := builtinRule(t, "SCN-704")
			r.Report.Aggregate = aggregate
			if diff := cmp.Diff(want, scanAggregate(t, r)); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanSettingsKeyIsFilePointer: location.key of a settings finding is
// the pointer of the value in its file, without the /doc member of the
// settings node. The fingerprint keeps the node pointer, so a baseline or
// suppression written by an earlier version still matches.
func TestScanSettingsKeyIsFilePointer(t *testing.T) {
	repo := writeRepo(t, map[string]string{".claude/settings.json": "{ \"disableAllHooks\": true }\n"})
	got, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{builtinRule(t, "SCN-705")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("findings = %+v, want one", got.Findings)
	}
	f := got.Findings[0]
	if f.Location.Key != "/disableAllHooks" || f.Location.KeyFormat != KeyJSONPointer {
		t.Errorf("key = %q (%s), want /disableAllHooks (%s)", f.Location.Key, f.Location.KeyFormat, KeyJSONPointer)
	}
	const released = "sha256:1c8338c115b20b87f879faf589f23f893fed43c1ea1dc5d3523c386a0a91a622"
	if f.Fingerprint != released {
		t.Errorf("fingerprint = %s, want the released %s", f.Fingerprint, released)
	}
}
