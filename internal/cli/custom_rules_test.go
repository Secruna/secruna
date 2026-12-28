// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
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

// TestScanCustomRulesPerRepository: in a run over two repositories a custom
// rule reports only in the repository that holds it, under that repository's
// unit id, and the same id may name a different rule in each repository. It
// holds for named PATHs and for work trees found below one PATH.
func TestScanCustomRulesPerRepository(t *testing.T) {
	bin := buildBinary(t)
	docs := strings.NewReplacer("ACME-001", "ACME-002", "^internal-", "^docs$").Replace(cliCustomRule)
	sharedA := strings.Replace(cliCustomRule, "ACME-001", "ACME-003", 1)
	sharedB := strings.Replace(docs, "ACME-002", "ACME-003", 1)
	work := t.TempDir()
	for name, files := range map[string]map[string]string{
		"a": {"ACME-001.yaml": cliCustomRule, "ACME-003.yaml": sharedA},
		"b": {"ACME-002.yaml": docs, "ACME-003.yaml": sharedB},
	} {
		repo := filepath.Join(work, "repos", name)
		gitRepo(t, repo, name)
		writeFile(t, filepath.Join(repo, ".mcp.json"), internalMCP)
		for file, content := range files {
			writeFile(t, filepath.Join(repo, ".secruna", "rules", file), content)
		}
	}
	want := []string{
		"github.com/acme/a ACME-001 internal-billing",
		"github.com/acme/a ACME-003 internal-billing",
		"github.com/acme/b ACME-002 docs",
		"github.com/acme/b ACME-003 docs",
	}
	for name, paths := range map[string][]string{
		"named":      {filepath.Join("repos", "a"), filepath.Join("repos", "b")},
		"discovered": {"repos"},
	} {
		t.Run(name, func(t *testing.T) {
			run := runBinary(t, bin, work, append([]string{"scan", "--output", "json", "--fail-on", "none"}, paths...)...)
			wantCode(t, run, 0)
			var r struct {
				Findings []struct {
					RuleID   string `json:"rule_id"`
					Unit     string `json:"unit"`
					Custom   bool   `json:"custom"`
					Evidence struct {
						Server string `json:"server"`
					} `json:"evidence"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(run.stdout), &r); err != nil {
				t.Fatalf("output is not JSON: %v", err)
			}
			var got []string
			for _, f := range r.Findings {
				if strings.HasPrefix(f.RuleID, "ACME-") != f.Custom {
					t.Errorf("%s in %s has custom %t", f.RuleID, f.Unit, f.Custom)
				}
				if f.Custom {
					got = append(got, f.Unit+" "+f.RuleID+" "+f.Evidence.Server)
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("custom findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanPRBaseCustomRules: with --pr-base-dir the custom rules are the
// base copies (scan-engine §4.13): deleting, weakening or adding a rule in the
// head changes no custom finding, rules.custom of the base configuration
// applies, and an invalid base rule or a base rules.custom_dir outside the
// snapshot exits 2 without a report instead of dropping the rules.
func TestScanPRBaseCustomRules(t *testing.T) {
	bin := buildBinary(t)
	const rule = ".secruna/rules/ACME-001.yaml"
	header := "schema: secruna.scan-config/v1\nrules:\n"
	for _, tc := range []struct {
		name         string
		base, head   map[string]string
		custom, code int
		stderr       string
	}{
		{name: "head deletes the rule", base: map[string]string{rule: cliCustomRule}, custom: 1},
		{name: "head weakens the rule", base: map[string]string{rule: cliCustomRule}, head: map[string]string{rule: strings.Replace(cliCustomRule, "^internal-", "^none$", 1)}, custom: 1},
		{name: "head adds a rule", head: map[string]string{rule: cliCustomRule}},
		{name: "base turns custom rules off", base: map[string]string{rule: cliCustomRule, ".secruna/scan.yaml": header + "  custom: false\n"}},
		{name: "base names a directory below the default", base: map[string]string{".secruna/rules/team/ACME-001.yaml": cliCustomRule, ".secruna/scan.yaml": header + "  custom_dir: .secruna/rules/team/\n"}, custom: 1},
		{name: "base rule invalid", base: map[string]string{rule: strings.Replace(cliCustomRule, "ACME-001", "SCN-999", 1)}, code: 2, stderr: "rule_invalid: --pr-base-dir: rules: " + rule},
		{name: "base custom_dir outside the snapshot", base: map[string]string{".secruna/scan.yaml": header + "  custom_dir: tools/rules\n"}, head: map[string]string{"tools/rules/ACME-001.yaml": cliCustomRule}, code: 2, stderr: "invalid scan configuration: with --pr-base-dir, rules.custom_dir is outside .secruna/rules"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, repo := customRepo(t, nil)
			base := filepath.Join(work, "base")
			for name, content := range tc.head {
				writeFile(t, filepath.Join(repo, filepath.FromSlash(name)), content)
			}
			files := map[string]bool{".secruna/scan.yaml": false}
			for name, content := range tc.base {
				writeFile(t, filepath.Join(base, filepath.FromSlash(name)), content)
				files[name] = true
			}
			if err := os.MkdirAll(base, 0o755); err != nil {
				t.Fatal(err)
			}
			prManifest(t, base, "", files)
			got := runBinary(t, bin, work, "scan", repo, "--output", "json", "--fail-on", "none", "--pr-base-dir", base)
			wantCode(t, got, tc.code)
			if !strings.Contains(got.stderr, tc.stderr) {
				t.Errorf("stderr %q does not name %q", got.stderr, tc.stderr)
			}
			if tc.code != 0 {
				if got.stdout != "" {
					t.Errorf("stdout %q, want no report", got.stdout)
				}
				return
			}
			var r customResult
			if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
				t.Fatalf("output is not JSON: %v", err)
			}
			custom := 0
			for _, f := range r.Findings {
				if f.Custom {
					custom++
				}
			}
			if custom != tc.custom {
				t.Errorf("%d custom findings, want %d: %s", custom, tc.custom, got.stdout)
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

// rulesTestPassingSuite is a custom rule with two listed cases that pass.
func rulesTestPassingSuite() map[string]string {
	withTests := cliCustomRule + "tests:\n  - { case: tp-1-internal, kind: true_positive, description: internal server }\n  - { case: tn-1-public, kind: true_negative, description: public server }\n"
	return map[string]string{
		"ACME-001.yaml": withTests,
		"ACME-001.tests/tp-1-internal/tree/dot-mcp.json": internalMCP,
		"ACME-001.tests/tp-1-internal/expected.json":     `[{"rule_id": "ACME-001", "evidence": {"server": "internal-billing"}}]`,
		"ACME-001.tests/tn-1-public/tree/dot-mcp.json":   `{"mcpServers": {"docs": {"command": "node", "args": ["docs.js"]}}}`,
		"ACME-001.tests/tn-1-public/expected.json":       `[]`,
	}
}

// TestRulesTestCommand: secruna rules test DIR runs the co-located cases of
// the custom rules: exit 0 when they pass, 1 when a case fails, a case
// directory is not listed or there is no case, 2 when a rule is invalid.
func TestRulesTestCommand(t *testing.T) {
	bin := buildBinary(t)
	pass := rulesTestPassingSuite()
	fail := map[string]string{}
	for k, v := range pass {
		fail[k] = v
	}
	fail["ACME-001.tests/tn-1-public/tree/dot-mcp.json"] = internalMCP
	// with returns the passing suite with one more file.
	with := func(name, content string) map[string]string {
		files := maps.Clone(pass)
		files[name] = content
		return files
	}

	for _, tc := range []struct {
		name  string
		files map[string]string
		code  int
		out   string
	}{
		{"pass", pass, 0, "ok   ACME-001/tp-1-internal"},
		{"fail", fail, 1, "FAIL ACME-001/tn-1-public: ruletest: ACME-001/tn-1-public: true_negative case has 0 expected and 1 actual findings"},
		{"no case", map[string]string{"ACME-001.yaml": cliCustomRule}, 1, ""},
		{"unlisted case", with("ACME-001.tests/tn-2-other/expected.json", `[]`), 1, "FAIL ACME-001/tn-2-other: the case directory is not listed in tests of the rule\n1 of 3 cases failed"},
		{"only an unlisted case", map[string]string{"ACME-001.yaml": cliCustomRule, "ACME-001.tests/tn-2-other/expected.json": `[]`}, 1, "FAIL ACME-001/tn-2-other: the case directory is not listed"},
		{"tests of no rule", with("ACME-009.tests/tn-1-public/expected.json", `[]`), 1, "FAIL ACME-009.tests: no custom rule has this id"},
		{"file beside the cases", with("ACME-001.tests/README.md", "text"), 0, "2 cases passed"},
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

// TestScanCustomRulesPipeline: a custom finding takes part in suppression,
// baseline and SARIF like a built-in one (scan-engine §4.13 item 4): a
// suppression of its id hides it, a baseline written with it hides it on
// the next run, and the SARIF run describes the rule in tool.driver.rules.
func TestScanCustomRulesPipeline(t *testing.T) {
	bin := buildBinary(t)
	only := []string{"--rule", "ACME-001", "--output", "json", "--fail-on", "medium"}

	t.Run("suppression", func(t *testing.T) {
		work, repo := customRepo(t, map[string]string{"ACME-001.yaml": cliCustomRule})
		writeFile(t, filepath.Join(repo, ".secruna", "scan.yaml"),
			"schema: secruna.scan-config/v1\nsuppress:\n  - rule: ACME-001\n    path: .mcp.json\n    reason: The internal server is approved for this repository\n")
		got := runBinary(t, bin, work, append([]string{"scan", repo}, only...)...)
		wantCode(t, got, 0)
		var r struct {
			Findings   []json.RawMessage `json:"findings"`
			Suppressed []struct {
				Finding struct {
					RuleID string `json:"rule_id"`
					Custom bool   `json:"custom"`
				} `json:"finding"`
			} `json:"suppressed"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
			t.Fatalf("output is not JSON: %v", err)
		}
		if len(r.Findings) != 0 || len(r.Suppressed) != 1 || r.Suppressed[0].Finding.RuleID != "ACME-001" || !r.Suppressed[0].Finding.Custom {
			t.Errorf("findings %d, suppressed %+v; want 0 and one custom ACME-001", len(r.Findings), r.Suppressed)
		}
	})

	t.Run("baseline", func(t *testing.T) {
		work, repo := customRepo(t, map[string]string{"ACME-001.yaml": cliCustomRule})
		base := filepath.Join(work, "base.json")
		wantCode(t, runBinary(t, bin, work, append([]string{"scan", repo, "--write-baseline", base}, only...)...), 1)
		got := runBinary(t, bin, work, append([]string{"scan", repo, "--baseline", base}, only...)...)
		wantCode(t, got, 0)
		var r struct {
			Findings  []json.RawMessage `json:"findings"`
			Baselined struct {
				Count int `json:"count"`
			} `json:"baselined"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
			t.Fatalf("output is not JSON: %v", err)
		}
		if len(r.Findings) != 0 || r.Baselined.Count != 1 {
			t.Errorf("findings %d, baselined %d; want 0 and 1", len(r.Findings), r.Baselined.Count)
		}
	})

	t.Run("sarif", func(t *testing.T) {
		work, repo := customRepo(t, map[string]string{"ACME-001.yaml": cliCustomRule})
		got := runBinary(t, bin, work, "scan", repo, "--rule", "ACME-001", "--output", "sarif")
		var s struct {
			Runs []struct {
				Tool struct {
					Driver struct {
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID    string `json:"ruleId"`
					RuleIndex *int   `json:"ruleIndex"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &s); err != nil || len(s.Runs) != 1 {
			t.Fatalf("SARIF does not decode to one run (%v):\n%s", err, got.stdout)
		}
		run := s.Runs[0]
		if len(run.Results) != 1 || run.Results[0].RuleID != "ACME-001" {
			t.Fatalf("results %+v, want one ACME-001 result", run.Results)
		}
		i := run.Results[0].RuleIndex
		if i == nil || *i < 0 || *i >= len(run.Tool.Driver.Rules) || run.Tool.Driver.Rules[*i].ID != "ACME-001" {
			t.Errorf("ruleIndex %v does not point at an ACME-001 descriptor in %+v", i, run.Tool.Driver.Rules)
		}
	})
}

// TestCustomRuleErrorEscaped: the loader error of an invalid custom rule
// (here a schema message naming a repository key) reaches stderr with its
// control characters escaped, for secruna scan and secruna rules test. A line
// break in the key is escaped too, so that it cannot forge a line of output.
func TestCustomRuleErrorEscaped(t *testing.T) {
	bin := buildBinary(t)
	bad := strings.Replace(cliCustomRule, "version: 1\n", "version: 1\n\"x\\e[31mred\\nforged line\": 1\n", 1)
	work, repo := customRepo(t, map[string]string{"ACME-001.yaml": bad})
	for name, got := range map[string]run{
		"scan":       runBinary(t, bin, work, "scan", repo, "--output", "json"),
		"rules test": runWithTemp(t, bin, repo, "rules", "test", ".secruna/rules"),
	} {
		if got.code != 2 || !strings.Contains(got.stderr, "rule_invalid") || !strings.Contains(got.stderr, "ACME-001.yaml") {
			t.Errorf("%s: exit %d, stderr %q; want 2 and rule_invalid naming the file", name, got.code, got.stderr)
		}
		if strings.ContainsRune(got.stderr, '\x1b') {
			t.Errorf("%s: stderr carries a raw escape character: %q", name, got.stderr)
		}
		if strings.Contains(got.stderr, "\nforged line") {
			t.Errorf("%s: a repository key starts a line of stderr: %q", name, got.stderr)
		}
	}
}

// TestRulesTestRefusesLinks: secruna rules test does not follow a symbolic
// link out of DIR: a linked <id>.tests directory, case directory or case
// file fails the case instead of reading the target.
func TestRulesTestRefusesLinks(t *testing.T) {
	bin := buildBinary(t)
	withTests := cliCustomRule + "tests:\n  - { case: tp-1-internal, kind: true_positive, description: internal server }\n"
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "tp-1-internal", "tree", "dot-mcp.json"), internalMCP)
	writeFile(t, filepath.Join(outside, "tp-1-internal", "expected.json"), `[{"rule_id": "ACME-001"}]`)
	writeFile(t, filepath.Join(outside, "case.yaml"), "scope: repo\n")
	case1 := filepath.Join(".secruna", "rules", "ACME-001.tests", "tp-1-internal")
	for _, tc := range []struct {
		name, link, target string
		local              bool
	}{
		{"tests directory", filepath.Join(".secruna", "rules", "ACME-001.tests"), outside, false},
		{"case directory", case1, filepath.Join(outside, "tp-1-internal"), false},
		{"expected.json", filepath.Join(case1, "expected.json"), filepath.Join(outside, "tp-1-internal", "expected.json"), true},
		{"case.yaml", filepath.Join(case1, "case.yaml"), filepath.Join(outside, "case.yaml"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, repo := customRepo(t, map[string]string{"ACME-001.yaml": withTests})
			if tc.local {
				writeFile(t, filepath.Join(repo, case1, "tree", "dot-mcp.json"), internalMCP)
				if tc.name != "expected.json" {
					writeFile(t, filepath.Join(repo, case1, "expected.json"), `[{"rule_id": "ACME-001"}]`)
				}
			}
			link := filepath.Join(repo, tc.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, link); err != nil {
				t.Fatal(err)
			}
			got := runWithTemp(t, bin, repo, "rules", "test", ".secruna/rules")
			if got.code != 1 || !strings.Contains(got.stdout, "FAIL ACME-001/tp-1-internal") || !strings.Contains(got.stdout, "symbolic link") {
				t.Errorf("exit %d, stdout %q; want 1 and a FAIL line naming the symbolic link", got.code, got.stdout)
			}
		})
	}
}
