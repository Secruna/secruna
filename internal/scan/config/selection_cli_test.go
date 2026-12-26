// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// statusRule is a custom rule of the given status that matches the MCP server
// of the test repository.
func statusRule(status string) string {
	return `schema: secruna.rule/v1
id: ACME-001
version: 1
status: ` + status + `
title: Acme MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity:
  default: medium
description:
  checks: "MCP servers named acme."
  rationale: "The server belongs in the managed configuration."
  false_positives: "Another server with this name."
remediation: "Remove the server from the repository configuration."
references:
  - { title: "MCP server configuration", url: "https://example.com/mcp", kind: vendor }
match:
  subject: { kind: mcp_server }
  where: { path: /name, equals: acme }
report:
  message: "MCP server {{server}} is configured."
  location: subject
  evidence:
    server: { from: "path:/name", upload: true }
`
}

// TestSelectionCLI exercises scan-engine §4.12 through the real binary.
// These are integration tests: the subprocess has an isolated home, fixed
// run date and deterministic output, and only scans files made by the test.
func TestSelectionCLI(t *testing.T) {
	// tools/go is a POSIX shell script; on Windows the toolchain of go.mod is on PATH.
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../../tools/go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}
	build := exec.CommandContext(t.Context(), goTool, "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build scan binary: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name, config string
		args         []string
		findings     []string
		hidden       int
		skipped      string
		code         int
		invalid      bool
		rule         string // status of the custom rule ACME-001; "" for none
		stderr       string // text stderr must hold
		silent       bool   // stderr must be empty
	}{
		{name: "control has medium and critical findings", findings: []string{"SCN-601:critical", "SCN-504:medium"}, code: 1},
		{name: "rule SCN-6 glob", args: []string{"--rule", "SCN-6*"}, findings: []string{"SCN-601:critical"}, code: 1},
		{name: "skip existing rule once", args: []string{"--rule", "SCN-6*", "--skip-rule", "SCN-601", "--skip-rule", "SCN-601"}, findings: []string{}, skipped: "SCN-601"},
		{name: "repository excludes every rule", config: "rules: {exclude: ['*']}\n", findings: []string{}},
		{name: "ignore repository exclusions", config: "rules: {exclude: ['*']}\n", args: []string{"--ignore-repo-config"}, findings: []string{"SCN-601:critical", "SCN-504:medium"}, code: 1},
		{name: "unknown key exits 2 with pointer", config: "rules: {unexpected: true}\n", code: 2, invalid: true},
		{name: "high hides one medium", args: []string{"--min-severity", "high"}, findings: []string{"SCN-601:critical"}, hidden: 1, code: 1},
		{name: "deprecated rule runs with a warning", rule: "deprecated", args: []string{"--rule", "ACME-*"}, findings: []string{"ACME-001:medium"}, stderr: "warning: rule ACME-001 is deprecated"},
		{name: "quiet drops the deprecated warning", rule: "deprecated", args: []string{"--rule", "ACME-*", "--quiet"}, findings: []string{"ACME-001:medium"}, silent: true},
		{name: "skipped deprecated rule gives no warning", rule: "deprecated", args: []string{"--rule", "ACME-*", "--skip-rule", "ACME-001"}, findings: []string{}, skipped: "ACME-001", silent: true},
		{name: "experimental rule is left out", rule: "experimental", findings: []string{"SCN-601:critical", "SCN-504:medium"}, code: 1},
		{name: "experimental rule runs with the flag", rule: "experimental", args: []string{"--rule", "ACME-*", "--experimental"}, findings: []string{"ACME-001:medium"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			repo := filepath.Join(work, "repo")
			writeSelectionFile(t, repo, ".git/config", "[remote \"origin\"]\nurl = https://github.com/acme/app.git\n")
			writeSelectionFile(t, repo, ".mcp.json", `{"mcpServers":{"acme":{"url":"http://10.0.0.5/mcp"}}}`)
			writeSelectionFile(t, repo, ".github/workflows/audit.yml", "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - run: claude -p audit\n")
			if tc.config != "" {
				writeSelectionFile(t, repo, ".secruna/scan.yaml", "schema: secruna.scan-config/v1\n"+tc.config)
			}
			if tc.rule != "" {
				writeSelectionFile(t, repo, ".secruna/rules/ACME-001.yaml", statusRule(tc.rule))
			}
			args := append([]string{"scan", repo, "--scope", "repo", "--output", "json", "--deterministic", "--today", "2026-11-20"}, tc.args...)
			cmd := exec.CommandContext(t.Context(), bin, args...)
			cmd.Dir = work
			cmd.Env = []string{"HOME=" + filepath.Join(work, "home"), "USERPROFILE=" + filepath.Join(work, "home"), "PATH=/usr/bin:/bin"}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			code := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatalf("execute scan: %v", err)
				}
				code = exit.ExitCode()
			}
			if code != tc.code {
				t.Fatalf("exit = %d, want %d; stderr: %s", code, tc.code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.stderr) || (tc.silent && stderr.Len() != 0) {
				t.Errorf("stderr = %q, want %q (silent %t)", stderr.String(), tc.stderr, tc.silent)
			}
			if tc.invalid {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "config_invalid") || !strings.Contains(stderr.String(), "/rules/unexpected") {
					t.Fatalf("invalid configuration: stdout %q, stderr %q", stdout.String(), stderr.String())
				}
				t.Logf("exit=%d stderr=%s", code, strings.TrimSpace(stderr.String()))
				return
			}
			if err := schema.Validate(schema.ScanV1, stdout.Bytes()); err != nil {
				t.Fatalf("scan result schema: %v", err)
			}
			var result struct {
				Findings    []schema.Finding     `json:"findings"`
				NotAssessed []schema.NotAssessed `json:"not_assessed"`
				Summary     struct {
					Hidden int `json:"hidden"`
				} `json:"summary"`
				Run struct {
					ExitCode int `json:"exit_code"`
				} `json:"run"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, len(result.Findings))
			for _, f := range result.Findings {
				ids = append(ids, f.RuleID+":"+f.Severity)
			}
			if diff := cmp.Diff(tc.findings, ids); diff != "" {
				t.Errorf("findings (-want +got): %s", diff)
			}
			if result.Summary.Hidden != tc.hidden || result.Run.ExitCode != code {
				t.Errorf("hidden=%d, recorded exit=%d; want %d, %d", result.Summary.Hidden, result.Run.ExitCode, tc.hidden, code)
			}
			if tc.skipped != "" {
				want := []schema.NotAssessed{{RuleID: tc.skipped, Unit: "github.com/acme/app", Reason: "rule_skipped"}}
				if diff := cmp.Diff(want, result.NotAssessed); diff != "" {
					t.Errorf("not_assessed (-want +got): %s", diff)
				}
				t.Logf("not_assessed=%+v", result.NotAssessed)
			}
			t.Logf("exit=%d findings=%v summary.hidden=%d", code, ids, result.Summary.Hidden)
		})
	}
}

func writeSelectionFile(t *testing.T, root, name, data string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
