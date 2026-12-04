// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanClientVersionAdvisory: through Scan with the
// catalogue's SCN-707 and SCN-503 (both ASI04) and a feed, SCN-707 is
// not_assessed requires_flag without --detect-versions and ASI04 reads
// partially_assessed. With the flag and no detectable client version, SCN-707
// is still not assessed (never "no finding"), now for the client's file.
func TestScanClientVersionAdvisory(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	var run []*rules.Rule
	var infos []report.RuleInfo

	for _, r := range all {
		if r.ID == "SCN-503" || r.ID == "SCN-707" {
			run = append(run, r)
			infos = append(infos, report.RuleInfo{ID: r.ID, ASI: r.ASI})
		}
	}

	if len(run) != 2 {
		t.Fatalf("catalogue rules SCN-503 and SCN-707: found %d", len(run))
	}

	repo := workTree(t)
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	feed := &rules.Feed{Version: 3, PublishedAt: "2026-11-20T08:00:00.000Z", ClientAdvisories: []rules.ClientAdvisory{{
		Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: "1.0.111", Severity: "high", SourceURL: "https://advisories.example.com/a",
	}}}

	without, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: run, Feed: feed, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if !requiresFlag(without) || len(without.Findings) != 0 {
		t.Fatalf("without the flag: not assessed %+v, findings %d; want SCN-707 requires_flag and no finding", without.NotAssessed, len(without.Findings))
	}

	units := make([]string, 0, len(without.Units))
	for _, u := range without.Units {
		units = append(units, u.ID)
	}

	cov := report.Coverage(report.CoverageInput{Rules: infos, NotAssessed: without.NotAssessed, Units: units, Complete: without.Complete})
	if got := cov["ASI04"]; got.Status != "partially_assessed" || !slices.Equal(got.RulesNotAssessed, []string{"SCN-707"}) {
		t.Errorf("ASI04 = %+v, want partially_assessed with SCN-707 not assessed", got)
	}

	with, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: run, Feed: feed, DetectVersions: true, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if requiresFlag(with) || len(with.Findings) != 0 || !slices.ContainsFunc(with.NotAssessed, func(na schema.NotAssessed) bool {
		return na.RuleID == "SCN-707" && na.Path == ".claude/settings.json"
	}) {
		t.Errorf("with the flag and no version: not assessed %+v, findings %d; want SCN-707 not assessed for .claude/settings.json", with.NotAssessed, len(with.Findings))
	}
}
