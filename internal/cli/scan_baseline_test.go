// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/baseline"
)

// TestScanBaselineLifecycle runs scan with --write-baseline and --baseline on
// one tree that changes between the runs: nothing new, a new finding, a
// medium finding that combined_with raises to high, a removed cause (FR-1.12).
func TestScanBaselineLifecycle(t *testing.T) {
	const (
		settings = `{"permissions":{"allow":["mcp__github__*"]}}`
		other    = `"github-other":{"command":"github-mcp-server","args":["stdio"]}`
		github   = `"github":{"command":"github-mcp-server","args":["stdio"]}`
	)

	repo, base := t.TempDir(), filepath.Join(t.TempDir(), "base.json")
	settingsFile, mcpFile := filepath.Join(repo, ".claude", "settings.json"), filepath.Join(repo, ".mcp.json")

	gitRepo(t, repo, "app")
	writeFile(t, settingsFile, settings)

	scan := func(t *testing.T, wantExit int, args ...string) suppressionResult {
		t.Helper()

		res, code, stderr := scanIn(t, append([]string{repo, "--rule", "SCN-506", "--rule", "SCN-509", "--fail-on", "medium"}, args...)...)
		if code != wantExit {
			t.Fatalf("exit %d, want %d; findings %v; stderr %s", code, wantExit, ruleIDs(res.Findings), stderr)
		}

		return res
	}

	check := func(t *testing.T, res suppressionResult, want baseline.Summary, findings ...string) {
		t.Helper()

		got := []string{}
		for _, f := range res.Findings {
			got = append(got, f.RuleID+" "+f.Severity)
		}

		slices.Sort(got)

		if !slices.Equal(got, findings) {
			t.Errorf("reported %v, want %v", got, findings)
		}

		if res.Baselined != want {
			t.Errorf("baselined %+v, want %+v", res.Baselined, want)
		}
	}

	check(t, scan(t, 1, "--write-baseline", base), baseline.Summary{}, "SCN-506 medium")

	medium := baseline.Summary{Count: 1, BySeverity: baseline.Counts{Medium: 1}}
	check(t, scan(t, 0, "--baseline", base), medium)

	writeFile(t, mcpFile, `{"mcpServers":{`+other+`}}`)
	check(t, scan(t, 1, "--baseline", base), medium, "SCN-509 medium")

	writeFile(t, mcpFile, `{"mcpServers":{`+github+`}}`)

	res := scan(t, 1, "--baseline", base)
	check(t, res, baseline.Summary{}, "SCN-506 high", "SCN-509 high")

	for _, f := range res.Findings {
		if noted := strings.Contains(f.Message, baseline.NoteSeverityIncreased); noted != (f.RuleID == "SCN-506") {
			t.Errorf("%s: severity-increase note = %t, want it on SCN-506 only", f.RuleID, noted)
		}
	}

	for _, file := range []string{settingsFile, mcpFile} {
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}

	check(t, scan(t, 0, "--baseline", base), baseline.Summary{Fixed: 1})
}
