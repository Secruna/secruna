// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/baseline"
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

func TestScanPRBaseHeadRule(t *testing.T) {
	repo, base := hookRepo(t), t.TempDir()
	writeFile(t, filepath.Join(repo, ".secruna/rules/hide.yaml"), "invalid custom rule: [")
	prManifest(t, base, "", map[string]bool{".secruna/scan.yaml": false})
	res, code, stderr := scanIn(t, repo, "--pr-base-dir", base, "--rule", "SCN-701", "--rule", "SCN-710")
	ids := ruleIDs(res.Findings)
	if code != 1 || !slices.Contains(ids, "SCN-710 .secruna/rules/hide.yaml") || !slices.Contains(ids, "SCN-701 .claude/settings.json") {
		t.Fatalf("exit %d, findings %v: %s", code, ids, stderr)
	}
}

func TestScanPRBaseRefuses(t *testing.T) {
	for _, kind := range []string{"missing", "invalid JSON", "parent", "outside", "missing copy", "config", "baseline", "empty config", "empty baseline", "empty dir", "user scope", "detect versions"} {
		t.Run(kind, func(t *testing.T) {
			repo, base := hookRepo(t), t.TempDir()
			files := map[string]bool{".secruna/scan.yaml": false}
			extra := []string{}
			switch kind {
			case "parent":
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
				prManifest(t, base, "", files)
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
			if code != 2 || out.Len() != 0 || errOut.Len() == 0 {
				t.Fatalf("exit %d stdout %s stderr %s", code, &out, &errOut)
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
