// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/pkg/schema"
)

func prManifest(t *testing.T, dir, baseline string, files map[string]bool) {
	t.Helper()
	entries := make([]map[string]any, 0, len(files))
	for name, present := range files {
		entries = append(entries, map[string]any{"path": name, "present": present})
	}
	slices.SortFunc(entries, func(a, b map[string]any) int { return strings.Compare(a["path"].(string), b["path"].(string)) })
	m := map[string]any{"schema": "secruna.pr-base/v1", "base": strings.Repeat("a", 40), "files": entries}
	if baseline != "" {
		m["baseline"] = baseline
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".secruna-pr-base"), string(data))
}

func TestScanPRBaseSuppression(t *testing.T) {
	for _, baseSuppress := range []bool{true, false} {
		name := "head adds suppression"
		if baseSuppress {
			name = "head removes suppression"
		}
		t.Run(name, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			baseConfig, headConfig := "schema: secruna.scan-config/v1\n", suppressHook
			if baseSuppress {
				baseConfig, headConfig = headConfig, baseConfig
			}
			writeFile(t, filepath.Join(base, ".secruna/scan.yaml"), baseConfig)
			writeFile(t, filepath.Join(repo, ".secruna/scan.yaml"), headConfig)
			prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": true})
			res, code, stderr := scanIn(t, repo, "--pr-base-dir", base, "--rule", "SCN-701", "--rule", "SCN-710")
			ids := ruleIDs(res.Findings)
			if code != 1 || !slices.Contains(ids, "SCN-710 .secruna/scan.yaml") {
				t.Fatalf("exit %d, findings %v: %s", code, ids, stderr)
			}
			if got := slices.Contains(ids, "SCN-701 .claude/settings.json"); got == baseSuppress {
				t.Fatalf("base suppression %v, findings %v", baseSuppress, ids)
			}
			if (len(res.Suppressed) > 0) != baseSuppress {
				t.Fatalf("suppressed: %+v", res.Suppressed)
			}
		})
	}
}

// TestScanPRBaseHeadRule: a head-only rule file yields SCN-710 and leaves
// the rules that run, their coverage and every other finding unchanged.
func TestScanPRBaseHeadRule(t *testing.T) {
	repo, base := hookRepo(t), t.TempDir()
	prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": false})
	run := func() (map[string]any, []string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), []string{"scan", repo, "--output", "json", "--deterministic", "--today", "2026-11-29", "--pr-base-dir", base}, &out, &errOut, cli.Build{Version: "0.1.0"})
		var doc map[string]any
		if code != 1 || json.Unmarshal(out.Bytes(), &doc) != nil {
			t.Fatalf("exit %d: %s", code, &errOut)
		}
		var res suppressionResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return doc, ruleIDs(res.Findings)
	}
	before, beforeIDs := run()
	writeFile(t, filepath.Join(repo, ".secruna/rules/hide.yaml"), "schema: secruna.rule/v1\nid: SCN-701\nversion: 2\nstatus: deprecated\nseverity:\n  default: info\n")
	after, afterIDs := run()
	if !slices.Contains(afterIDs, "SCN-710 .secruna/rules/hide.yaml") || !slices.Contains(afterIDs, "SCN-701 .claude/settings.json") {
		t.Fatalf("findings %v", afterIDs)
	}
	afterIDs = slices.DeleteFunc(afterIDs, func(id string) bool { return id == "SCN-710 .secruna/rules/hide.yaml" })
	if !slices.Equal(beforeIDs, afterIDs) {
		t.Fatalf("head rule changed findings: %v -> %v", beforeIDs, afterIDs)
	}
	for _, doc := range []map[string]any{before, after} {
		// The SCN-710 finding itself is counted under ASI04; the rules
		// and their assessment state must not move.
		for _, entry := range doc["coverage"].(map[string]any) {
			delete(entry.(map[string]any), "findings")
		}
	}
	for _, key := range []string{"coverage", "tool", "not_assessed"} {
		if !reflect.DeepEqual(before[key], after[key]) {
			t.Fatalf("head rule changed %s: %v -> %v", key, before[key], after[key])
		}
	}
}

// TestScanPRBaseHeadConfig: a head scan.yaml that narrows the rule selection
// or the walk does not apply; the same file without the flag does.
func TestScanPRBaseHeadConfig(t *testing.T) {
	for name, head := range map[string]string{
		"rule excluded": "rules:\n  exclude: [SCN-701]\n",
		"walk excluded": "walk:\n  exclude_paths: ['.claude/**']\n",
	} {
		t.Run(name, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			writeFile(t, filepath.Join(repo, ".secruna/scan.yaml"), "schema: secruna.scan-config/v1\n"+head)
			prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": false})
			control, _, stderr := scanIn(t, repo, "--rule", "SCN-701", "--rule", "SCN-101", "--fail-on", "none")
			if slices.Contains(ruleIDs(control.Findings), "SCN-701 .claude/settings.json") {
				t.Fatalf("control: head config does not hide the finding: %s", stderr)
			}
			res, code, stderr := scanIn(t, repo, "--pr-base-dir", base, "--rule", "SCN-701", "--rule", "SCN-101", "--rule", "SCN-710")
			ids := ruleIDs(res.Findings)
			if code != 1 || !slices.Contains(ids, "SCN-701 .claude/settings.json") || !slices.Contains(ids, "SCN-710 .secruna/scan.yaml") {
				t.Fatalf("exit %d, findings %v: %s", code, ids, stderr)
			}
		})
	}
}

// TestScanPRBaseChangedLimit: the merged SCN-710 path list keeps the
// --config-changed limit; a longer list is refused, not truncated.
func TestScanPRBaseChangedLimit(t *testing.T) {
	repo, base := hookRepo(t), t.TempDir()
	files := map[string]bool{".secruna/scan.yaml": false}
	for i := range 102 {
		name := fmt.Sprintf(".secruna/rules/base-%03d.yaml", i)
		files[name] = true
		writeFile(t, filepath.Join(base, name), "base")
		writeFile(t, filepath.Join(repo, fmt.Sprintf(".secruna/rules/head-%03d.yaml", i)), "head")
	}
	prManifest(t, base, "", files)
	var out, errOut bytes.Buffer
	code := cli.Run(t.Context(), []string{"scan", repo, "--output", "json", "--today", "2026-11-29", "--pr-base-dir", base}, &out, &errOut, cli.Build{Version: "0.1.0"})
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "changed scan configuration paths exceed 202") {
		t.Fatalf("exit %d stdout %d bytes stderr %s", code, out.Len(), &errOut)
	}
}

// TestScanPRBaseFormatCharacters: a head rule file name with a Unicode
// format character (bidirectional override) never reaches a report.
func TestScanPRBaseFormatCharacters(t *testing.T) {
	repo, base := hookRepo(t), t.TempDir()
	writeFile(t, filepath.Join(repo, ".secruna/rules/a\u202egnp.yaml"), "x")
	prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": false})
	var out, errOut bytes.Buffer
	code := cli.Run(t.Context(), []string{"scan", repo, "--output", "json", "--today", "2026-11-29", "--pr-base-dir", base}, &out, &errOut, cli.Build{Version: "0.1.0"})
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "rules path is unsafe") || strings.Contains(errOut.String(), "\u202e") {
		t.Fatalf("exit %d stdout %d bytes stderr %q", code, out.Len(), &errOut)
	}
	_, code, stderr := scanIn(t, repo, "--config-changed", ".secruna/rules/a\u2066b.yaml")
	if code != 2 || strings.Contains(stderr, "\u2066") {
		t.Fatalf("--config-changed with a format character: exit %d %q", code, stderr)
	}
}

func TestScanPRBaseRefuses(t *testing.T) {
	for kind, want := range map[string]string{
		"missing":         "pr-base manifest is missing",
		"invalid JSON":    "pr-base manifest is not valid bounded JSON",
		"parent":          "pr-base path is unsafe",
		"parent baseline": "pr-base baseline path is unsafe",
		"outside":         "pr-base path is outside the watched set",
		"missing copy":    "pr-base listed file is absent from the directory",
		"config":          "--pr-base-dir excludes --config and --baseline",
		"baseline":        "--pr-base-dir excludes --config and --baseline",
		"empty config":    "--pr-base-dir excludes --config and --baseline",
		"empty baseline":  "--pr-base-dir excludes --config and --baseline",
		"empty dir":       "--pr-base-dir requires a directory",
		"user scope":      "--pr-base-dir requires repository content",
		"detect versions": "--pr-base-dir excludes --detect-versions",
	} {
		t.Run(kind, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			files := map[string]bool{".secruna/scan.yaml": false}
			extra := []string{}
			selected := ""
			switch kind {
			case "parent":
				files["../x"] = false
			case "parent baseline":
				selected = "../x"
				files["../x"] = false
			case "outside":
				files["other.yaml"] = false
			case "missing copy":
				files[".secruna/scan.yaml"] = true
			case "config":
				extra = []string{"--config", "unused"}
			case "baseline":
				extra = []string{"--baseline", "unused"}
			case "empty config":
				extra = []string{"--config="}
			case "empty baseline":
				extra = []string{"--baseline="}
			case "user scope":
				extra = []string{"--scope", "user"}
			case "detect versions":
				extra = []string{"--detect-versions"}
			}
			if kind != "missing" {
				prManifest(t, base, selected, files)
			}
			if kind == "invalid JSON" {
				writeFile(t, filepath.Join(base, ".secruna-pr-base"), "{")
			}
			if kind == "empty dir" {
				base = ""
			}
			output := filepath.Join(t.TempDir(), "report.json")
			args := append([]string{"scan", repo, "--today", "2026-11-29", "--pr-base-dir", base, "--output", "json=" + output}, extra...)
			var out, errOut bytes.Buffer
			code := cli.Run(t.Context(), args, &out, &errOut, cli.Build{Version: "0.1.0"})
			if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), want) {
				t.Fatalf("exit %d stdout %s stderr %s, want %q", code, &out, &errOut, want)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("report exists: %v", err)
			}
		})
	}
}

func TestScanPRBaseBaseline(t *testing.T) {
	for _, mode := range []string{"replaced at head", "removed at head", "omitted selection", "absent selection"} {
		t.Run(mode, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			initial, code, stderr := scanIn(t, repo, "--rule", "SCN-701")
			if code != 1 {
				t.Fatalf("initial exit %d: %s", code, stderr)
			}
			full, err := baseline.Encode(initial.Findings, baseline.Meta{ToolVersion: "0.1.0", RulesVersion: "2026.11"})
			if err != nil {
				t.Fatal(err)
			}
			empty, err := baseline.Encode(nil, baseline.Meta{ToolVersion: "0.1.0", RulesVersion: "2026.11"})
			if err != nil {
				t.Fatal(err)
			}
			configText := "schema: secruna.scan-config/v1\nbaseline: head.json\n"
			writeFile(t, filepath.Join(base, ".secruna/scan.yaml"), configText)
			writeFile(t, filepath.Join(repo, ".secruna/scan.yaml"), configText)
			writeFile(t, filepath.Join(repo, "head.json"), string(full))
			selected := "baseline.json"
			files := map[string]bool{".secruna/scan.yaml": true, "baseline.json": true}
			wantHook := true
			switch mode {
			case "replaced at head":
				writeFile(t, filepath.Join(base, selected), string(empty))
				writeFile(t, filepath.Join(repo, selected), string(full))
			case "removed at head":
				writeFile(t, filepath.Join(base, selected), string(full))
				wantHook = false
			case "omitted selection":
				selected = ""
				delete(files, "baseline.json")
			case "absent selection":
				files[selected] = false
				writeFile(t, filepath.Join(repo, selected), string(full))
			}
			prManifest(t, base, selected, files)
			res, code, stderr := scanIn(t, repo, "--pr-base-dir", base, "--rule", "SCN-701", "--rule", "SCN-710")
			ids := ruleIDs(res.Findings)
			if code != 1 || slices.Contains(ids, "SCN-701 .claude/settings.json") != wantHook {
				t.Fatalf("exit %d, findings %v: %s", code, ids, stderr)
			}
			if selected != "" && !slices.Contains(ids, "SCN-710 baseline.json") {
				t.Fatalf("missing baseline change: %v", ids)
			}
		})
	}
}

// TestScanPRBaseCustomRulesHead: the custom rules of the base run on a pull
// request, whatever the head does to them, and only as the base selects them.
func TestScanPRBaseCustomRulesHead(t *testing.T) {
	const config = "schema: secruna.scan-config/v1\n"
	quiet := strings.Replace(cliCustomRule, "^internal-", "^nothing-", 1)
	for name, tc := range map[string]struct {
		config, dir string // base scan.yaml and directory of the base rule
		head        string // head copy of the rule; "" when deleted
		runs        bool
	}{
		"same at head":     {"", ".secruna/rules", cliCustomRule, true},
		"deleted at head":  {"", ".secruna/rules", "", true},
		"weakened at head": {config, ".secruna/rules", quiet, true},
		"subdirectory":     {config + "rules:\n  custom_dir: ./.secruna/rules/team/\n", ".secruna/rules/team", "", true},
		"off at base":      {config + "rules:\n  custom: false\n", ".secruna/rules", cliCustomRule, false},
		"off, other dir":   {config + "rules:\n  custom: false\n  custom_dir: tools/rules\n", ".secruna/rules", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			rule := tc.dir + "/ACME-001.yaml"
			writeFile(t, filepath.Join(repo, ".mcp.json"), internalMCP)
			writeFile(t, filepath.Join(base, rule), cliCustomRule)
			if tc.head != "" {
				writeFile(t, filepath.Join(repo, rule), tc.head)
			}
			if tc.config != "" {
				writeFile(t, filepath.Join(base, ".secruna/scan.yaml"), tc.config)
			}
			prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": tc.config != "", rule: true})
			res, code, stderr := scanIn(t, repo, "--pr-base-dir", base)
			if code != cli.ExitFindings {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			ran := slices.ContainsFunc(res.Findings, func(f schema.Finding) bool { return f.RuleID == "ACME-001" && f.Custom })
			if ran != tc.runs {
				t.Fatalf("base rule ran %v, want %v: %v", ran, tc.runs, ruleIDs(res.Findings))
			}
			if got := slices.Contains(ruleIDs(res.Findings), "SCN-710 "+rule); got != (tc.head != cliCustomRule) {
				t.Fatalf("SCN-710 for the rule file %v: %v", got, ruleIDs(res.Findings))
			}
		})
	}
}

// TestScanPRBaseCustomRulesRefused: base rules that cannot run stop the scan;
// they are not left out of a report that then looks clean.
func TestScanPRBaseCustomRulesRefused(t *testing.T) {
	for name, tc := range map[string]struct{ config, rule, want string }{
		"invalid rule":    {"", "schema: secruna.rule/v1\n", "rule_invalid: --pr-base-dir: rules: .secruna/rules/ACME-001.yaml"},
		"other directory": {"rules:\n  custom_dir: tools/rules\n", cliCustomRule, "rules.custom_dir is outside .secruna/rules"},
		"parent":          {"rules:\n  custom_dir: .secruna/rules/../other\n", cliCustomRule, "rules.custom_dir is outside .secruna/rules"},
		"name prefix":     {"rules:\n  custom_dir: .secruna/rules-other\n", cliCustomRule, "rules.custom_dir is outside .secruna/rules"},
	} {
		t.Run(name, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			writeFile(t, filepath.Join(base, ".secruna/scan.yaml"), "schema: secruna.scan-config/v1\n"+tc.config)
			writeFile(t, filepath.Join(base, ".secruna/rules/ACME-001.yaml"), tc.rule)
			prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": true, ".secruna/rules/ACME-001.yaml": true})
			var out, errOut bytes.Buffer
			code := cli.Run(t.Context(), []string{"scan", repo, "--output", "json", "--today", "2026-11-29", "--pr-base-dir", base}, &out, &errOut, cli.Build{Version: "0.1.0"})
			if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("exit %d stdout %d bytes stderr %s, want %q", code, out.Len(), &errOut, tc.want)
			}
		})
	}
}

// TestScanPRBaseRepositories: with several repositories each head is compared
// with the one base, and no head configuration applies.
func TestScanPRBaseRepositories(t *testing.T) {
	same, other, base := hookRepo(t), hookRepo(t), t.TempDir()
	gitRepo(t, other, "other")
	const config = "schema: secruna.scan-config/v1\n"
	writeFile(t, filepath.Join(base, ".secruna/scan.yaml"), config)
	writeFile(t, filepath.Join(same, ".secruna/scan.yaml"), config)
	writeFile(t, filepath.Join(other, ".secruna/scan.yaml"), suppressHook)
	prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": true})
	res, code, stderr := scanIn(t, same, other, "--pr-base-dir", base, "--rule", "SCN-701", "--rule", "SCN-710")
	if code != cli.ExitFindings {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	units := map[string][]string{}
	for _, f := range res.Findings {
		units[f.RuleID] = append(units[f.RuleID], f.Unit)
	}
	if len(units["SCN-701"]) != 2 || len(res.Suppressed) != 0 {
		t.Fatalf("SCN-701 in %v, suppressed %v", units["SCN-701"], res.Suppressed)
	}
	if len(units["SCN-710"]) != 1 || !strings.Contains(units["SCN-710"][0], "other") {
		t.Fatalf("SCN-710 in %v, want only the changed repository", units["SCN-710"])
	}
}
