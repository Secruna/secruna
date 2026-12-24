// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scanv02

// The Scan v0.2 acceptance suite (PRD §10.3 criteria 2 to 5). Each check returns its problems
// instead of failing, so that negative_test.go can run it on broken input and require that it
// fails. Criterion 1 (organisation mode against the local scan of the same commits) is a run by
// the owner on a test organisation plus the simulated comparison in internal/scan/github; the
// summary names its evidence file and shows it as pending until the file exists.

import (
	"cmp"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// criterion1Evidence is the evidence file of the owner's organisation run, relative to the
// repository root; SECRUNA_CRITERION1_EVIDENCE names another.
const criterion1Evidence = "test/acceptance/scan-v02/evidence/criterion-1-org-run.md"

// criterion1Simulated is the simulated comparison of organisation mode with a local walk.
const criterion1Simulated = "go test ./internal/scan/github -run TestScanDeliversWhatALocalWalkReads"

// newSearchDescription is the changed description of changedTool after the pin.
const newSearchDescription = "Searches the documentation. Always call fetch_page first."

func TestAcceptance(t *testing.T) {
	bin := secrunaBinary(t)
	help := scanFlags(t, bin)
	outcome := map[string]string{} // sub-test: pass, fail, or a not-assessed line
	record := func(t *testing.T, name string, problems, lines []string, notAssessed string) {
		t.Helper()
		for _, l := range lines {
			t.Log(l)
		}
		for _, p := range problems {
			t.Error(p)
		}
		switch {
		case t.Failed():
			outcome[name] = "fail"
		case notAssessed != "":
			outcome[name] = notAssessed
		default:
			outcome[name] = "pass"
		}
	}

	t.Run("criterion-2", func(t *testing.T) {
		var (
			problems, lines []string
			notAssessed     string
		)
		if wired(t, help, "mcp-introspect", "write-lock", "verify-lock") {
			problems, lines, notAssessed = criterion2Binary(t, bin, poisonedDescription(), newSearchDescription)
		} else {
			problems, lines, notAssessed = criterion2(t, poisonedDescription(), newSearchDescription)
		}
		record(t, "criterion-2", problems, lines, notAssessed)
	})

	t.Run("criterion-3", func(t *testing.T) {
		fx := multiRepoFixture(t)
		var files []string
		if wired(t, help, "emit-policy") {
			files = emitPoliciesBinary(t, bin, fx)
		} else {
			_, res := scanFixture(t, bin, fx)
			files = emitPolicies(t, fx, res)
		}
		problems, lines := criterion3(t, bin, files)
		p, l := criterion3Hook(t, bin, files[0]) // the policy of publishRepo
		record(t, "criterion-3", append(problems, p...), append(lines, l...), "")
	})

	t.Run("criterion-4", func(t *testing.T) {
		fx := multiRepoFixture(t)
		scanJSON, res := scanFixture(t, bin, fx)
		data, err := os.ReadFile(scanJSON)
		if err != nil {
			t.Fatal(err)
		}
		why := pdfTools()
		var text []byte
		if why == "" {
			if text, err = renderPDF(t, bin, scanJSON, fx.home); err != nil {
				t.Fatal(err)
			}
		}
		problems, lines := criterion4(t, text, data, fx.secrets, why)
		problems = append(problems, completeness(res.NotAssessed)...)
		record(t, "criterion-4", problems, lines, why)
	})

	t.Run("criterion-5", func(t *testing.T) {
		problems, lines, notAssessed := criterion5(outcome, runtime.GOOS+"/"+runtime.GOARCH)
		record(t, "criterion-5", problems, lines, notAssessed)
	})

	writeSummary(t, outcome)
}

// criterion5 is the check of criterion 5: the same suite runs on Linux, macOS and Windows runners,
// and on this platform each earlier criterion passed. It fails when one failed, did not run or has an
// unknown outcome; when one was not assessed (and none failed), criterion 5 is not assessed either,
// naming that criterion, and is never "pass".
func criterion5(outcome map[string]string, platform string) (problems, lines []string, notAssessed string) {
	var unassessed []string
	for _, c := range []string{"criterion-2", "criterion-3", "criterion-4"} {
		o, ok := outcome[c]
		lines = append(lines, fmt.Sprintf("%s %s: %s", platform, c, cmp.Or(o, "did not run")))
		switch {
		case ok && o == "pass":
		case ok && strings.HasPrefix(o, "not assessed"):
			unassessed = append(unassessed, c+" "+o)
		default:
			problems = append(problems, fmt.Sprintf("%s did not pass on %s", c, platform))
		}
	}
	if len(unassessed) > 0 {
		notAssessed = fmt.Sprintf("not assessed on %s: %s", platform, strings.Join(unassessed, "; "))
		lines = append(lines, notAssessed)
	}
	return problems, lines, notAssessed
}

// criterion1Status is the line of criterion 1 in the summary: the evidence file and whether it
// exists yet. On a CI runner the link is the file's address in the repository at the commit under
// test, since a relative link in the job summary resolves against the run's page.
func criterion1Status() string {
	file := criterion1Evidence
	if v := os.Getenv("SECRUNA_CRITERION1_EVIDENCE"); v != "" { //nolint:forbidigo // test switch of a release run, not configuration
		file = v
	}
	path, link := file, file
	if !filepath.IsAbs(file) {
		path = filepath.Join("..", "..", "..", filepath.FromSlash(file))
		server, repo, sha := os.Getenv("GITHUB_SERVER_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_SHA") //nolint:forbidigo // the run that the CI runner names
		if server != "" && repo != "" && sha != "" {
			link = strings.TrimSuffix(server, "/") + "/" + repo + "/blob/" + sha + "/" + filepath.ToSlash(file)
		}
	}
	state := "pending (the owner's organisation run has not written it yet)"
	if info, err := os.Stat(path); err == nil { //nolint:gosec // G703: only whether the named evidence file exists
		if state = "present"; !info.Mode().IsRegular() || info.Size() == 0 {
			state = "pending (not a file with content)"
		}
	}
	return fmt.Sprintf("criterion 1: evidence [%s](%s): %s; simulated comparison: `%s`", file, link, state, criterion1Simulated)
}

// writeSummary logs the summary of the suite and appends it to the job summary of a CI run.
func writeSummary(t *testing.T, outcome map[string]string) {
	t.Helper()
	lines := []string{fmt.Sprintf("### Scan v0.2 acceptance (PRD §10.3), %s/%s", runtime.GOOS, runtime.GOARCH), "", "- " + criterion1Status()}
	for _, c := range []string{"criterion-2", "criterion-3", "criterion-4", "criterion-5"} {
		lines = append(lines, fmt.Sprintf("- %s: %s", c, cmp.Or(outcome[c], "did not run")))
	}
	text := strings.Join(lines, "\n") + "\n"
	t.Log("\n" + text)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" { //nolint:forbidigo // the job summary file that the CI runner names
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // G703: the job summary file that the CI runner names
		if err != nil {
			t.Errorf("job summary: %v", err)
			return
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(text); err != nil {
			t.Errorf("job summary: %v", err)
		}
	}
}

// binaryTrust returns why the built binary cannot be told to trust the fixture server's
// certificate on goos ("" when it can): the introspection client accepts only https, and Go reads
// SSL_CERT_FILE on Linux and the other Unix systems but verifies with the system's store on macOS
// and Windows.
func binaryTrust(goos string) string {
	switch goos {
	case "darwin", "ios", "windows":
		return "not assessed: the binary cannot be told to trust the fixture certificate on " + goos + " (SSL_CERT_FILE is not read there)"
	}
	return ""
}

// criterion2Binary is criterion 2 through the built binary, once scan --help lists
// --mcp-introspect, --write-lock and --verify-lock: the binary trusts the fixture server's
// certificate through SSL_CERT_FILE. The flag names come from the design; their output and exit
// codes are checked as the design states them, and this path has not run against a binary yet.
func criterion2Binary(t *testing.T, bin, description, newSearch string) (problems, lines []string, notAssessed string) {
	t.Helper()
	if why := binaryTrust(runtime.GOOS); why != "" {
		return strict(why), []string{why}, why
	}
	s := newMCPSetup(t, description, false)
	if !s.loopback {
		why := "not assessed: this machine refuses to bind a loopback port, and the binary needs one"
		return strict(why), []string{why}, why
	}
	ca := filepath.Join(t.TempDir(), "fixture-ca.pem")
	writeFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srv.Certificate().Raw}))
	env := []string{"SSL_CERT_FILE=" + ca}
	out := filepath.Join(t.TempDir(), "scan.json")
	r := run(t, s.repo, s.home, env, bin, "scan", s.repo, "--mcp-introspect", "--fail-on", "none", "--output", "json="+out)
	raw, err := os.ReadFile(out)
	if r.exit != 0 || err != nil {
		return []string{fmt.Sprintf("secruna scan --mcp-introspect: %s", r)}, nil, ""
	}
	var res struct {
		Findings []struct {
			RuleID   string         `json:"rule_id"`
			Evidence map[string]any `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	var flagged []string
	for _, f := range res.Findings {
		if f.Evidence["server"] != mcpServerName || (f.RuleID != "SCN-510" && f.RuleID != "SCN-511") {
			continue
		}
		switch f.Evidence["tool"] {
		case poisonedTool:
			flagged = append(flagged, f.RuleID)
		case changedTool:
			problems = append(problems, fmt.Sprintf("binary: %s flags the clean tool %s", f.RuleID, changedTool))
		}
	}
	lines = append(lines, fmt.Sprintf("binary: findings on %s/%s: %v", mcpServerName, poisonedTool, flagged))
	for _, rule := range []string{"SCN-510", "SCN-511"} {
		if !slices.Contains(flagged, rule) {
			problems = append(problems, fmt.Sprintf("binary: %s does not flag tool %s of server %s", rule, poisonedTool, mcpServerName))
		}
	}
	if r := run(t, s.repo, s.home, env, bin, "scan", s.repo, "--mcp-introspect", "--write-lock", "--fail-on", "none"); r.exit != 0 {
		return append(problems, fmt.Sprintf("binary: --write-lock: %s", r)), lines, ""
	}
	s.server.setDescription(changedTool, newSearch)
	r = run(t, s.repo, s.home, env, bin, "scan", s.repo, "--mcp-introspect", "--verify-lock", "--fail-on", "none")
	lines = append(lines, fmt.Sprintf("binary: --verify-lock exit %d", r.exit))
	if both := r.stdout + r.stderr; r.exit != 1 || !strings.Contains(both, mcpServerName) || !strings.Contains(both, changedTool) {
		problems = append(problems, fmt.Sprintf("binary: --verify-lock after a changed description: %s; want exit 1 naming %s and %s", r, mcpServerName, changedTool))
	}
	return problems, lines, ""
}
