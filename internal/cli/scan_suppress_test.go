// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanSuppressionExpiryAndReason checks expires and reason of a
// suppression in the scan configuration (FR-1.11, scan-engine §7.1 items 1, 3
// and 4): the entry applies through its expires date; from the next day the
// finding is reported again with a suppression_expired warning that names the
// line of the entry; an entry without a reason, or a configuration that
// cannot be read, exits 2 and writes no result.
func TestScanSuppressionExpiryAndReason(t *testing.T) {
	t.Parallel()

	const (
		entry  = "schema: secruna.scan-config/v1\nsuppress:\n  - rule: SCN-701\n    path: .claude/settings.json\n"
		reason = "    reason: The hook is reviewed by the team\n"
	)

	for _, tc := range []struct {
		name, config string // config "" makes scan.yaml a directory
		code         int
	}{
		{"expires on the run date", entry + reason + "    expires: 2026-11-29\n", cli.ExitOK},
		{"expired the day before", entry + reason + "    expires: 2026-11-28\n", cli.ExitFindings},
		{"without a reason", entry, cli.ExitUsage},
		{"empty reason", entry + "    reason: \"\"\n", cli.ExitUsage},
		{"expires is not a date", entry + reason + "    expires: 2026-02-30\n", cli.ExitUsage},
		{"unreadable file", "", cli.ExitUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := hookRepo(t)
			file := filepath.Join(repo, ".secruna", "scan.yaml")
			if tc.config != "" {
				writeFile(t, file, tc.config)
			} else if err := os.MkdirAll(file, 0o750); err != nil {
				t.Fatal(err)
			}

			sarif := filepath.Join(t.TempDir(), "scan.sarif")
			res, code, stderr := scanIn(t, repo, "--rule", "SCN-701", "--output", "sarif="+sarif)
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, stderr)
			}
			if code == cli.ExitUsage {
				if !strings.Contains(stderr, "invalid scan configuration") {
					t.Errorf("stderr %q does not name the scan configuration", stderr)
				}
				if _, err := os.Stat(sarif); !os.IsNotExist(err) {
					t.Errorf("a result was written: %v", err)
				}
				return
			}

			applies := code == cli.ExitOK
			if (len(res.Suppressed) > 0) != applies || (len(res.Findings) > 0) == applies {
				t.Errorf("findings %v, suppressed %d", ruleIDs(res.Findings), len(res.Suppressed))
			}
			expired := slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
				return d.Code == "suppression_expired" && d.Class == "warning" && d.Path == ".secruna/scan.yaml" && d.Line == 3
			})
			if expired == applies {
				t.Errorf("suppression_expired reported: %v; diagnostics %+v", expired, res.Diagnostics)
			}
		})
	}
}

// TestScanSuppressionInvalidGlob: a fault that the configuration schema does
// not find, a malformed path glob, is refused when the suppressions are
// loaded: the scan exits 2 with suppression_invalid and the line of the entry
// (scan-engine §7.1 item 3), from the repository file and from --config, and
// writes no result.
func TestScanSuppressionInvalidGlob(t *testing.T) {
	t.Parallel()

	const config = "schema: secruna.scan-config/v1\nsuppress:\n  - rule: SCN-701\n    path: \"[a\"\n    reason: The hook is reviewed by the team\n"

	for _, name := range []string{"repository file", "config file"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := hookRepo(t)
			sarif := filepath.Join(t.TempDir(), "scan.sarif")
			args := []string{repo, "--rule", "SCN-701", "--output", "sarif=" + sarif}
			if name == "config file" {
				file := filepath.Join(t.TempDir(), "scan.yaml")
				writeFile(t, file, config)
				args = append(args, "--config", file)
			} else {
				writeFile(t, filepath.Join(repo, ".secruna", "scan.yaml"), config)
			}

			_, code, stderr := scanIn(t, args...)
			if code != cli.ExitUsage {
				t.Fatalf("exit %d, want %d: %s", code, cli.ExitUsage, stderr)
			}
			if want := "suppression_invalid: line 3: path is not a path glob"; !strings.Contains(stderr, want) {
				t.Errorf("stderr %q does not contain %q", stderr, want)
			}
			if _, err := os.Stat(sarif); !os.IsNotExist(err) {
				t.Errorf("a result was written: %v", err)
			}
		})
	}
}

// TestScanSuppressionsUserUnit checks which suppressions reach the findings
// of the user unit (scan-engine §7.1): those of --config apply to every unit;
// those of a repository file, or of its base copy, apply to that repository
// only, so a scanned repository cannot hide a finding of this machine's own
// configuration.
func TestScanSuppressionsUserUnit(t *testing.T) {
	bin := buildBinary(t)
	work := t.TempDir()
	repo, base := filepath.Join(work, "repo"), filepath.Join(work, "base")
	gitRepo(t, repo, "app")
	const settings = `{"permissions":{"defaultMode":"bypassPermissions"}}`
	writeFile(t, filepath.Join(repo, ".claude", "settings.json"), settings)
	writeFile(t, filepath.Join(work, "home", ".claude", "settings.json"), settings)

	const all = "schema: secruna.scan-config/v1\nsuppress:\n  - rule: \"*\"\n    reason: Hide every finding of the scan\n"
	writeFile(t, filepath.Join(repo, ".secruna", "scan.yaml"), all)
	writeFile(t, filepath.Join(base, ".secruna", "scan.yaml"), all)
	writeFile(t, filepath.Join(work, "config.yaml"), all)
	prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": true})

	const userFinding, repoFinding = "user SCN-104", "github.com/acme/app SCN-104"

	for _, tc := range []struct {
		name                 string
		args                 []string
		code                 int
		findings, suppressed []string
	}{
		{"user", []string{"--scope", "user"}, cli.ExitFindings, []string{userFinding}, nil},
		{"user, config file", []string{"--scope", "user", "--config", "config.yaml"}, cli.ExitOK, nil, []string{userFinding}},
		{"all, repository file", []string{"--scope", "all", "repo"}, cli.ExitFindings, []string{userFinding}, []string{repoFinding}},
		{"all, base copy", []string{"--scope", "all", "repo", "--pr-base-dir", "base"}, cli.ExitFindings, []string{userFinding}, []string{repoFinding}},
		{"all, config file", []string{"--scope", "all", "repo", "--config", "config.yaml"}, cli.ExitOK, nil, []string{repoFinding, userFinding}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// In a container SCN-104 is low, not high: --fail-on low makes the
			// exit code say on every machine whether a finding was left.
			got := runBinary(t, bin, work, append([]string{"scan", "--rule", "SCN-104", "--fail-on", "low", "--output", "json", "--today", "2026-11-29"}, tc.args...)...)
			wantCode(t, got, tc.code)
			var res suppressionResult
			if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
				t.Fatal(err)
			}
			var findings, suppressed []string
			for _, f := range res.Findings {
				findings = append(findings, f.Unit+" "+f.RuleID)
			}
			for _, s := range res.Suppressed {
				suppressed = append(suppressed, s.Finding.Unit+" "+s.Finding.RuleID)
			}
			slices.Sort(findings)
			slices.Sort(suppressed)
			if diff := cmp.Diff(tc.findings, findings); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.suppressed, suppressed); diff != "" {
				t.Errorf("suppressed (-want +got):\n%s", diff)
			}
		})
	}
}
