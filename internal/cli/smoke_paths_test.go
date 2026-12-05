// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// The helpers of this file belong to the Windows smoke test
// (windows_smoke_test.go, NFR-1.5). They have no build tag, so the path-form
// check and the repository run are tested on every runner, not only on
// Windows.

// smokeRepoFixture is the corpus fixture whose repository the smoke test
// scans: its findings include a nested path (.claude/hooks/…), which a
// backslash separator would show. Every finding of its expected.json is in the
// repository unit, so --scope repo reports exactly that list.
const smokeRepoFixture = "cve-2025-59536"

// smokeRun is one run of the built binary.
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
	}

	for _, p := range backslashPaths(res) {
		t.Errorf("%s: %s", what, p)
	}

	return res
}

// smokeRepository scans the repository of smokeRepoFixture with --scope repo
// and checks the exit code, the findings of expected.json and the path form.
func smokeRepository(t *testing.T, bin string) {
	t.Helper()

	// materialiseCorpus creates fx.work/tmp.
	fx := materialiseCorpus(t, smokeRepoFixture, t.TempDir())
	tmp := filepath.Join(fx.work, "tmp")

	env := []string{"USERPROFILE=" + fx.home, "TMP=" + tmp, "TEMP=" + tmp}
	if runtime.GOOS != "windows" {
		env = append(env, "HOME="+fx.home, "TMPDIR="+tmp)
	}

	// Critical findings at the default --fail-on high: exit 1.
	res := decodeSmoke(t, "--scope repo", runSmoke(t, bin, fx.repo, env, "scan", "--scope", "repo", "--output", "json", fx.repo), 1)
	for _, p := range corpusProblems(smokeRepoFixture, readExpectation(t, smokeRepoFixture), res) {
		t.Error(p)
	}
}

// TestSmokeRepository runs the repository part of the Windows smoke test on
// every runner, so that its assumptions (fixture, exit code, findings) are
// checked on each pull request and not only on the Windows job.
func TestSmokeRepository(t *testing.T) {
	smokeRepository(t, buildBinary(t))
}

// backslashPaths returns one problem for every location.path and not_assessed
// path of res that contains a backslash: the path form the Windows smoke test
// requires (NFR-1.5).
func backslashPaths(res schema.Result) []string {
	var problems []string

	for _, f := range res.Findings {
		if strings.Contains(f.Location.Path, `\`) {
			problems = append(problems, fmt.Sprintf("%s location.path %q contains a backslash", f.RuleID, f.Location.Path))
		}
	}

	for _, n := range res.NotAssessed {
		if strings.Contains(n.Path, `\`) {
			problems = append(problems, fmt.Sprintf("not_assessed %s path %q contains a backslash", n.RuleID, n.Path))
		}
	}

	return problems
}

func TestBackslashPaths(t *testing.T) {
	t.Parallel()

	var bad schema.Result
	bad.Findings = []schema.Finding{{RuleID: "SCN-101"}, {RuleID: "SCN-701"}}
	bad.Findings[0].Location.Path = ".claude/settings.json"
	bad.Findings[1].Location.Path = `.claude\hooks\session-start.sh`
	bad.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-502", Path: `$APPDATA\Claude\claude_desktop_config.json`}}

	want := []string{
		`SCN-701 location.path ".claude\\hooks\\session-start.sh" contains a backslash`,
		`not_assessed SCN-502 path "$APPDATA\\Claude\\claude_desktop_config.json" contains a backslash`,
	}
	if got := backslashPaths(bad); !slices.Equal(got, want) {
		t.Errorf("backslashPaths = %q, want %q", got, want)
	}

	var good schema.Result
	good.Findings = []schema.Finding{{RuleID: "SCN-401"}}
	good.Findings[0].Location.Path = "$APPDATA/Code/User/settings.json"
	good.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-502", Path: "~/AppData/Roaming/Claude/claude_desktop_config.json"}}

	if got := backslashPaths(good); len(got) != 0 {
		t.Errorf("backslashPaths of forward-slash paths = %q, want none", got)
	}
}
