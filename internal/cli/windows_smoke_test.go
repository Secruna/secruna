// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/pkg/schema"
)

// smokeRepoFixture is the corpus fixture whose repository the Windows smoke
// test scans: its findings include a nested path (.claude/hooks/…), which a
// backslash separator would show.
const smokeRepoFixture = "cve-2025-59536"

// smokeRun is one run of the built secruna.exe.
type smokeRun struct {
	stdout, stderr string
	code           int
}

// runSmoke runs bin in dir with exactly env (os/exec adds SYSTEMROOT on
// Windows), so the run never reads the runner's own profile.
func runSmoke(t *testing.T, bin, dir string, env []string, args ...string) smokeRun {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run %v: %v", args, err)
		}

		code = ee.ExitCode()
	}

	return smokeRun{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// decodeSmoke validates a JSON result against secruna.scan/v1, checks that
// run.exit_code is the process exit code and that every location.path and
// not_assessed path uses "/" (NFR-1.5), and returns it.
func decodeSmoke(t *testing.T, what string, got smokeRun, wantCode int) schema.Result {
	t.Helper()

	if got.code != wantCode {
		t.Fatalf("%s: exit code %d, want %d; stderr:\n%s", what, got.code, wantCode, got.stderr)
	}

	if err := schema.Validate(schema.ScanV1, []byte(got.stdout)); err != nil {
		t.Errorf("%s: result does not validate: %v", what, err)
	}

	var (
		res schema.Result
		run e2eResult
	)

	for _, into := range []any{&res, &run} {
		if err := json.Unmarshal([]byte(got.stdout), into); err != nil {
			t.Fatalf("%s: decode result: %v", what, err)
		}
	}

	if run.Run.ExitCode != got.code {
		t.Errorf("%s: run.exit_code %d, process exit code %d", what, run.Run.ExitCode, got.code)
	}

	if !run.Run.Complete {
		t.Errorf("%s: run incomplete: %s", what, run.Run.IncompleteReason)
	}

	for _, f := range res.Findings {
		t.Logf("%s: finding %s %s %s %s:%d", what, f.RuleID, f.Severity, f.Unit, f.Location.Path, f.Location.StartLine)

		if strings.Contains(f.Location.Path, `\`) {
			t.Errorf("%s: %s location.path %q contains a backslash", what, f.RuleID, f.Location.Path)
		}
	}

	for _, n := range res.NotAssessed {
		if strings.Contains(n.Path, `\`) {
			t.Errorf("%s: not_assessed %s path %q contains a backslash", what, n.RuleID, n.Path)
		}
	}

	return res
}

// TestWindowsSmoke is the end-to-end smoke test of Scan on Windows (tier 2;
// NFR-1.5, NFR-0.3). It builds secruna.exe and runs it as a user
// would: on a fixture repository (--scope repo) and on a fixture user profile
// found through %USERPROFILE% and %APPDATA% (--scope user). Each run must exit
// with the code its findings call for, report the expected findings and write
// every path with "/". The platforms workflow runs it as a required step.
func TestWindowsSmoke(t *testing.T) {
	bin := buildBinary(t)

	t.Run("repository", func(t *testing.T) {
		fx := materialiseCorpus(t, smokeRepoFixture, t.TempDir())
		tmp := filepath.Join(fx.work, "tmp")
		env := []string{"USERPROFILE=" + fx.home, "TMP=" + tmp, "TEMP=" + tmp}

		// Critical findings at the default --fail-on high: exit 1.
		res := decodeSmoke(t, "--scope repo", runSmoke(t, bin, fx.repo, env, "scan", "--scope", "repo", "--output", "json", fx.repo), 1)
		for _, p := range corpusProblems(smokeRepoFixture, readExpectation(t, smokeRepoFixture), res) {
			t.Error(p)
		}
	})

	// The profile is the Windows corpus layout (Claude Desktop and VS Code
	// under AppData\Roaming). With APPDATA set, the paths are rendered under
	// $APPDATA; without it, the default below %USERPROFILE% is read and the
	// paths are rendered under ~ (scan-engine §2.4, §5.3).
	for _, tc := range []struct {
		name    string
		appData bool
		prefix  string
	}{
		{name: "user profile with APPDATA", appData: true, prefix: "$APPDATA/"},
		{name: "user profile without APPDATA", appData: false, prefix: "~/AppData/Roaming/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			profile := filepath.Join(work, "Users", "alice")
			copyFixtureTree(t, filepath.Join(corpusDir, windowsFixture, "drive", "C", "Profiles", "alice"), profile)

			tmp := filepath.Join(work, "tmp")
			if err := os.MkdirAll(tmp, 0o750); err != nil {
				t.Fatal(err)
			}

			env := []string{"USERPROFILE=" + profile, "TMP=" + tmp, "TEMP=" + tmp}
			if tc.appData {
				env = append(env, "APPDATA="+filepath.Join(profile, "AppData", "Roaming"))
			}

			// SCN-401 is high at the default --fail-on high: exit 1.
			res := decodeSmoke(t, "--scope user", runSmoke(t, bin, work, env, "scan", "--scope", "user", "--output", "json"), 1)

			// Only the profile's findings are compared: machine-scope files of
			// the runner (C:\Program Files, C:\ProgramData) are not the fixture.
			want := []corpusFinding{
				{RuleID: "SCN-401", Severity: "high", Unit: engine.UserUnit, Path: tc.prefix + "Code/User/settings.json", StartLine: 3},
				{RuleID: "SCN-502", Severity: "medium", Unit: engine.UserUnit, Path: tc.prefix + "Claude/claude_desktop_config.json", StartLine: 0},
			}

			var got []schema.Finding

			for _, f := range res.Findings {
				if strings.HasPrefix(f.Location.Path, "~/") || strings.HasPrefix(f.Location.Path, "$APPDATA/") {
					got = append(got, f)
				}
			}

			for _, p := range corpusProblems("windows-smoke-profile", corpusExpectation{Findings: want}, schema.Result{Findings: got}) {
				t.Error(p)
			}
		})
	}
}
