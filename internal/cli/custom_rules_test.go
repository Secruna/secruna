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
	"strings"
	"testing"
)

// cliCustomRule flags an MCP server whose name starts with "internal-".
const cliCustomRule = `schema: secruna.rule/v1
id: ACME-001
version: 1
title: Internal MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity:
  default: medium
description:
  checks: "MCP servers whose name marks them as internal."
  rationale: "Internal servers belong in the managed configuration."
  false_positives: "A public server whose name starts with internal-."
remediation: "Remove the internal server from the repository configuration."
references:
  - { title: "MCP server configuration", url: "https://example.com/mcp", kind: vendor }
match:
  subject: { kind: mcp_server }
  where: { path: /name, matches: "^internal-" }
report:
  message: "MCP server {{server}} is internal."
  location: subject
  evidence:
    server: { from: "path:/name", upload: true }
`

const internalMCP = `{"mcpServers": {"internal-billing": {"command": "node", "args": ["server.js"]}, "docs": {"command": "node", "args": ["docs.js"]}}}`

type customResult struct {
	Findings []struct {
		RuleID          string `json:"rule_id"`
		Custom          bool   `json:"custom"`
		CountsForFailOn *bool  `json:"counts_for_fail_on"`
		Evidence        struct {
			Server string `json:"server"`
		} `json:"evidence"`
	} `json:"findings"`
}

// customRepo makes a work tree with .mcp.json and the given files under
// .secruna/rules, and returns the work directory and the repository.
func customRepo(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	gitRepo(t, repo, "repo")
	writeFile(t, filepath.Join(repo, ".mcp.json"), internalMCP)
	for name, content := range files {
		writeFile(t, filepath.Join(repo, ".secruna", "rules", filepath.FromSlash(name)), content)
	}
	return work, repo
}

// runWithTemp is runBinary with TMPDIR set to a test directory, for the
// work directories of secruna rules test.
func runWithTemp(t *testing.T, bin, dir string, args ...string) run {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + filepath.Join(dir, "home"), "PATH=/usr/bin:/bin", "TMPDIR=" + t.TempDir()}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	return run{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// TestScanCustomRules: a custom rule in .secruna/rules flags the internal MCP
// server with its own id and custom: true, counts for --fail-on, appears in
// SARIF, and is not loaded under --ignore-repo-config or rules.custom: false
// (scan-engine §4.13, FR-2.13).
func TestScanCustomRules(t *testing.T) {
	bin := buildBinary(t)
	work, repo := customRepo(t, map[string]string{"ACME-001.yaml": cliCustomRule})

	got := runBinary(t, bin, work, "scan", repo, "--output", "json", "--fail-on", "medium")
	wantCode(t, got, 1)
	var r customResult
	if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	var custom int
	for _, f := range r.Findings {
		if f.RuleID != "ACME-001" {
			continue
		}
		custom++
		if !f.Custom || f.Evidence.Server != "internal-billing" || f.CountsForFailOn == nil || !*f.CountsForFailOn {
			t.Errorf("custom finding = %+v, want custom, server internal-billing, counting for fail-on", f)
		}
	}
	if custom != 1 {
		t.Errorf("%d ACME-001 findings, want 1: %s", custom, got.stdout)
	}

	sarif := runBinary(t, bin, work, "scan", repo, "--output", "sarif")
	if !strings.Contains(sarif.stdout, `"ruleId": "ACME-001"`) && !strings.Contains(sarif.stdout, `"ruleId":"ACME-001"`) {
		t.Errorf("SARIF has no ACME-001 result:\n%s", sarif.stdout)
	}

	for name, args := range map[string][]string{
		"ignore-repo-config": {"--ignore-repo-config"},
		"custom false":       nil,
	} {
		t.Run(name, func(t *testing.T) {
			if name == "custom false" {
				writeFile(t, filepath.Join(repo, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\nrules:\n  custom: false\n")
				t.Cleanup(func() { writeFile(t, filepath.Join(repo, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\n") })
			}
			got := runBinary(t, bin, work, append([]string{"scan", repo, "--output", "json"}, args...)...)
			if got.code > 1 || strings.Contains(got.stdout, "ACME-001") {
				t.Errorf("exit %d, output names ACME-001 or failed:\n%s\n%s", got.code, got.stdout, got.stderr)
			}
		})
	}
}

// TestScanCustomRulesInvalid: a custom rule with match.detector, one with an
// SCN- id and one duplicating another id each exit 2 with a message naming
// the file, and so does a 201st rule file.
func TestScanCustomRulesInvalid(t *testing.T) {
	bin := buildBinary(t)
	detector := strings.Replace(cliCustomRule, "  subject: { kind: mcp_server }\n  where: { path: /name, matches: \"^internal-\" }\n", "  detector: mcp_shadowing\n", 1)
	tooMany := map[string]string{}
	for i := range 201 {
		id := fmt.Sprintf("ACME-%03d", i)
		tooMany[id+".yaml"] = strings.Replace(cliCustomRule, "ACME-001", id, 1)
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		file  string
	}{
		{"detector", map[string]string{"detector.yaml": detector}, "detector.yaml"},
		{"SCN id", map[string]string{"scn.yaml": strings.Replace(cliCustomRule, "ACME-001", "SCN-999", 1)}, "scn.yaml"},
		{"duplicate", map[string]string{"a.yaml": cliCustomRule, "b.yaml": cliCustomRule}, "b.yaml"},
		{"201 files", tooMany, "ACME-200.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, repo := customRepo(t, tc.files)
			got := runBinary(t, bin, work, "scan", repo, "--output", "json")
			wantCode(t, got, 2)
			if got.stdout != "" || !strings.Contains(got.stderr, "rule_invalid") || !strings.Contains(got.stderr, tc.file) {
				t.Errorf("stdout %q stderr %q, want no report and rule_invalid naming %s", got.stdout, got.stderr, tc.file)
			}
		})
	}
}

// TestRulesTestCommand: secruna rules test DIR runs the co-located cases of
// the custom rules: exit 0 when they pass, 1 when a case fails or there is
// no case, 2 when a rule is invalid.
func TestRulesTestCommand(t *testing.T) {
	bin := buildBinary(t)
	withTests := cliCustomRule + "tests:\n  - { case: tp-1-internal, kind: true_positive, description: internal server }\n  - { case: tn-1-public, kind: true_negative, description: public server }\n"
	pass := map[string]string{
		"ACME-001.yaml": withTests,
		"ACME-001.tests/tp-1-internal/tree/dot-mcp.json": internalMCP,
		"ACME-001.tests/tp-1-internal/expected.json":     `[{"rule_id": "ACME-001", "evidence": {"server": "internal-billing"}}]`,
		"ACME-001.tests/tn-1-public/tree/dot-mcp.json":   `{"mcpServers": {"docs": {"command": "node", "args": ["docs.js"]}}}`,
		"ACME-001.tests/tn-1-public/expected.json":       `[]`,
	}
	fail := map[string]string{}
	for k, v := range pass {
		fail[k] = v
	}
	fail["ACME-001.tests/tn-1-public/tree/dot-mcp.json"] = internalMCP

	for _, tc := range []struct {
		name  string
		files map[string]string
		code  int
		out   string
	}{
		{"pass", pass, 0, "ok   ACME-001/tp-1-internal"},
		{"fail", fail, 1, "FAIL ACME-001/tn-1-public: ruletest: ACME-001/tn-1-public: true_negative case has 0 expected and 1 actual findings"},
		{"no case", map[string]string{"ACME-001.yaml": cliCustomRule}, 1, ""},
		{"invalid", map[string]string{"ACME-001.yaml": strings.Replace(cliCustomRule, "ACME-001", "SCN-999", 1)}, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, repo := customRepo(t, tc.files)
			got := runWithTemp(t, bin, repo, "rules", "test", ".secruna/rules")
			if got.code != tc.code {
				t.Fatalf("exit code = %d, want %d; stdout:\n%s\nstderr:\n%s", got.code, tc.code, got.stdout, got.stderr)
			}
			if !strings.Contains(got.stdout, tc.out) {
				t.Errorf("stdout %q, want %q", got.stdout, tc.out)
			}
		})
	}
}
