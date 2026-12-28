// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/pkg/schema"
)

// TestWindowsSmoke is the end-to-end smoke test of Scan on Windows (tier 2;
// NFR-1.5, NFR-0.3). It builds secruna.exe and runs it as a user
// would: on a fixture repository (--scope repo) and on a fixture user profile
// found through %USERPROFILE% and %APPDATA% (--scope user). Each run must exit
// with the code its findings call for, report the expected findings and write
// every path with "/". The platforms workflow runs it as a required step.
func TestWindowsSmoke(t *testing.T) {
	bin := buildBinary(t)

	t.Run("repository", func(t *testing.T) { smokeRepository(t, bin) })

	// The roaming directory is the Windows corpus layout (Claude Desktop and
	// VS Code under AppData\Roaming). With APPDATA set, it lives outside the
	// profile and the default below %USERPROFILE% is empty, so the findings
	// exist only if %APPDATA% decides where Scan reads; they are rendered under
	// $APPDATA. Without APPDATA, it is the default below %USERPROFILE% and the
	// paths are rendered under ~ (scan-engine §2.4, §5.3).
	roamingFixture := filepath.Join(corpusDir, windowsFixture, "drive", "C", "Profiles", "alice", "AppData", "Roaming")

	for _, tc := range []struct {
		name    string
		appData bool
		prefix  string
	}{
		{name: "user profile with APPDATA outside it", appData: true, prefix: "$APPDATA/"},
		{name: "user profile without APPDATA", appData: false, prefix: "~/AppData/Roaming/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			profile := filepath.Join(work, "Users", "alice")

			tmp := filepath.Join(work, "tmp")
			for _, dir := range []string{profile, tmp} {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}

			env := []string{"USERPROFILE=" + profile, "TMP=" + tmp, "TEMP=" + tmp}

			if tc.appData {
				roaming := filepath.Join(work, "Roaming")
				copyFixtureTree(t, roamingFixture, roaming)
				env = append(env, "APPDATA="+roaming)
			} else {
				copyFixtureTree(t, roamingFixture, filepath.Join(profile, "AppData", "Roaming"))
			}

			// SCN-401 ships with confidence low, which never counts for
			// --fail-on (scan-rules-catalogue); SCN-502 is medium with
			// confidence high, so --fail-on medium exits 1 on the profile.
			args := []string{"scan", "--scope", "user", "--fail-on", "medium", "--output", "json"}
			res := decodeSmoke(t, "--scope user", runSmoke(t, bin, work, env, args...), 1)

			// Only the profile's findings are compared: machine-scope files of
			// the runner (C:\Program Files, C:\ProgramData) are not the fixture.
			want := []corpusFinding{
				{RuleID: "SCN-401", Severity: "high", Unit: engine.UserUnit, Path: tc.prefix + "Code/User/settings.json", StartLine: 3},
				{RuleID: "SCN-502", Severity: "medium", Unit: engine.UserUnit, Path: tc.prefix + "Claude/claude_desktop_config.json", StartLine: 0},
			}

			var got []schema.Finding

			// The smoke test checks where Scan reads and how it writes the
			// paths; the evidence of these rules is pinned by their fixtures.
			for _, f := range res.Findings {
				if strings.HasPrefix(f.Location.Path, "~/") || strings.HasPrefix(f.Location.Path, "$APPDATA/") {
					f.Evidence = nil
					got = append(got, f)
				}
			}

			for _, p := range corpusProblems("windows-smoke-profile", corpusExpectation{Findings: want}, schema.Result{Findings: got}) {
				t.Error(p)
			}
		})
	}
}
