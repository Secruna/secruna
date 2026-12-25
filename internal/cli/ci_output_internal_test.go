// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// ciRun writes both CI formats for one engine finding at loc and returns
// the exit code, the files' contents and stderr.
func ciRun(t *testing.T, loc schema.Location) (int, map[string]string, string) {
	t.Helper()

	f := schema.Finding{
		ID: "f_000000000001", RuleID: "SCN-501", Title: "Title", Target: "docs", Severity: "high", Confidence: "high",
		Unit: "acme/app", Location: loc, Remediation: "Review it.", Fingerprint: "sha256:01",
	}
	sc := scanned{
		res: engine.Result{
			Complete: true, Units: []engine.UnitResult{{ID: "acme/app"}}, Findings: []schema.Finding{f},
		},
		junitRules: map[string][]report.RuleInfo{"acme/app": {{ID: "SCN-501"}}}, junitFindings: []schema.Finding{f},
	}
	dir := t.TempDir()
	sf := scanFlags{scope: "repo", failOn: "high", deterministic: true}
	for _, format := range []string{"codequality", "junit"} {
		sf.outputs = append(sf.outputs, outputSpec{format: format, file: filepath.Join(dir, format)})
	}

	var stdout, stderr bytes.Buffer
	code, _ := writeOutputs(t.Context(), &sf, &sc, engine.Start{At: time.Unix(0, 0).UTC()}, ExitFindings, 1, &stdout, &stderr, Build{Version: "0.1.0"})

	files := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(data)
	}

	return code, files, stderr.String()
}

// TestJUnitUsesAssembledFindings: the JUnit output shows the logical path of
// the assembled result, as every other format does, not the engine's form.
func TestJUnitUsesAssembledFindings(t *testing.T) {
	code, files, stderr := ciRun(t, schema.Location{Path: `services\api//.mcp.json`, StartLine: 3})
	if code != ExitFindings {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for format, want := range map[string]string{
		"codequality": `"path": "services/api/.mcp.json"`,
		"junit":       ">services/api/.mcp.json:3&#xA;Review it.<",
	} {
		if !bytes.Contains([]byte(files[format]), []byte(want)) {
			t.Errorf("%s lacks %s:\n%s", format, want, files[format])
		}
	}
}

// TestJUnitLateHitWritesNothing: a late hit in the JUnit bytes ends the run
// with exit 3 and no output file, not with a malformed document.
func TestJUnitLateHitWritesNothing(t *testing.T) {
	code, files, stderr := ciRun(t, schema.Location{Path: "config/password", StartLine: 12345678})
	if code != ExitInternal || len(files) != 0 {
		t.Errorf("exit %d, %d files; want %d and none", code, len(files), ExitInternal)
	}
	if want := "secruna scan: internal error: the junit output is invalid\n"; stderr != want {
		t.Errorf("stderr %q, want %q", stderr, want)
	}
}
