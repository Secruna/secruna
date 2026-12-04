// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/schema"
)

// hostEnvironment is the oracle for the environment the binary reports:
// the container markers of scan-engine §3.4 probed here directly, not
// through parse.Environment, so that a wrong detection in that function
// cannot agree with itself. runBinary passes no CI variable, so the only
// other outcome is workstation.
func hostEnvironment() string {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Lstat(p); err == nil {
			return "container"
		}
	}
	return "workstation"
}

// userAppDir is where the binary looks for VS Code user settings under
// HOME on this platform; the golden fixtures use the Linux form .config.
func userAppDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "Library/Application Support"
	case "windows":
		return "AppData/Roaming"
	}
	return ".config"
}

// TestScanAutoApprovalFixtures runs every golden case of SCN-401 and
// SCN-402 through the binary and requires each finding of expected.json,
// field by field, and no other. The environment cannot be pinned for the
// binary, so for SCN-401 severity and evidence.environment are recomputed
// from hostEnvironment: low in a container, else high in user scope and
// medium in project scope.
func TestScanAutoApprovalFixtures(t *testing.T) {
	bin := buildBinary(t)
	env := hostEnvironment()
	for _, id := range []string{"SCN-401", "SCN-402"} {
		dir := filepath.Join("../../rules", id+".tests")
		cases, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(cases) < 6 {
			t.Fatalf("%s: want at least six fixtures, got %d", id, len(cases))
		}
		for _, c := range cases {
			t.Run(id+"/"+c.Name(), func(t *testing.T) {
				t.Parallel()
				src := filepath.Join(dir, c.Name())
				var cfg struct {
					Scope     string `yaml:"scope"`
					Container bool   `yaml:"container"`
				}
				if data, err := os.ReadFile(filepath.Join(src, "case.yaml")); err == nil {
					if err := yaml.Unmarshal(data, &cfg); err != nil {
						t.Fatal(err)
					}
				}
				repo := t.TempDir()
				args := []string{"scan", repo}
				if cfg.Scope == "user" {
					copyFixtureTree(t, filepath.Join(src, "home", "dot-config"), filepath.Join(repo, "home", filepath.FromSlash(userAppDir())))
					args = []string{"scan", "--scope", "user"}
				} else {
					copyFixtureTree(t, filepath.Join(src, "tree"), repo)
					gitRepo(t, repo, "app")
				}
				data, err := os.ReadFile(filepath.Join(src, "expected.json"))
				if err != nil {
					t.Fatal(err)
				}
				var expected []map[string]any
				if err := json.Unmarshal(data, &expected); err != nil {
					t.Fatal(err)
				}
				got := runBinary(t, bin, repo, append(args, "--rule", id, "--output", "json", "--fail-on", "low", "--today", "2026-11-26")...)
				if got.code != 0 {
					t.Fatalf("exit=%d stderr=%s", got.code, got.stderr)
				}
				if err := schema.Validate(schema.ScanV1, []byte(got.stdout)); err != nil {
					t.Fatal(err)
				}
				var result struct {
					Run struct {
						Complete bool `json:"complete"`
						ExitCode int  `json:"exit_code"`
					} `json:"run"`
					Findings    []map[string]any     `json:"findings"`
					NotAssessed []schema.NotAssessed `json:"not_assessed"`
					Diagnostics []schema.Diagnostic  `json:"diagnostics"`
				}
				if err := json.Unmarshal([]byte(got.stdout), &result); err != nil {
					t.Fatal(err)
				}
				if !result.Run.Complete || result.Run.ExitCode != 0 {
					t.Fatalf("run=%+v", result.Run)
				}
				// User scope reports the sources this mode cannot read (other
				// clients' MDM and run modes) as unit records with no rule;
				// any other record, or one of this rule, fails the case.
				for _, na := range result.NotAssessed {
					if cfg.Scope != "user" || na.RuleID != "" || na.Reason != "unsupported_in_mode" {
						t.Fatalf("not assessed: %+v", na)
					}
				}
				// As scanExit: a class other than warning or info is an error.
				for _, d := range result.Diagnostics {
					if d.Class != "warning" && d.Class != "info" {
						t.Errorf("diagnostic class=%q code=%s", d.Class, d.Code)
					}
				}
				for _, f := range result.Findings {
					if f["rule_id"] != id || f["confidence"] != "low" || f["counts_for_fail_on"] != false {
						t.Errorf("rule=%v confidence=%v counts_for_fail_on=%v", f["rule_id"], f["confidence"], f["counts_for_fail_on"])
					}
				}
				if len(result.Findings) != len(expected) {
					t.Fatalf("findings=%d want=%d", len(result.Findings), len(expected))
				}
				matched := make([]bool, len(result.Findings))
				for i, want := range expected {
					if id == "SCN-401" {
						pinSCN401(want, env, userAppDir())
					}
					j := 0
					for ; j < len(result.Findings); j++ {
						if !matched[j] && reflect.DeepEqual(any(want), subsetOf(want, result.Findings[j])) {
							matched[j] = true
							break
						}
					}
					if j == len(result.Findings) {
						w, _ := json.Marshal(want)
						t.Errorf("expected finding %d not in output: %s", i+1, w)
					}
				}
				if t.Failed() {
					t.Fatalf("stdout: %s", got.stdout)
				}
				t.Logf("findings=%d matched expected.json; confidence=low counts_for_fail_on=false exit=0 environment=%s", len(result.Findings), env)
			})
		}
	}
}

// pinSCN401 rewrites a golden SCN-401 finding for the host: severity and
// evidence.environment from env, the severity modifiers dropped (they name
// the case that applied), and the Linux user settings path mapped to app.
func pinSCN401(want map[string]any, env, app string) {
	sev := "medium"
	switch {
	case env == "container":
		sev = "low"
	case want["scope"] == "user":
		sev = "high"
	}
	want["severity"] = sev
	if ev, ok := want["evidence"].(map[string]any); ok {
		ev["environment"] = env
		delete(ev, "severity_modifiers")
	}
	if loc, ok := want["location"].(map[string]any); ok {
		if p, ok := loc["path"].(string); ok {
			loc["path"] = strings.Replace(p, "~/.config/", fmt.Sprintf("~/%s/", app), 1)
		}
	}
}

func TestScanAutoApprovalMalformed(t *testing.T) {
	bin := buildBinary(t)
	for _, id := range []string{"SCN-401", "SCN-402"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			gitRepo(t, repo, "app")
			if err := os.MkdirAll(filepath.Join(repo, ".vscode"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, ".vscode/settings.json"), []byte(`{"chat.tools.global.autoApprove": true,`), 0o600); err != nil {
				t.Fatal(err)
			}
			got := runBinary(t, bin, repo, "scan", repo, "--rule", id, "--output", "json", "--fail-on", "low", "--strict", "--today", "2026-11-26")
			var result struct {
				Findings    []schema.Finding     `json:"findings"`
				NotAssessed []schema.NotAssessed `json:"not_assessed"`
			}
			if err := json.Unmarshal([]byte(got.stdout), &result); err != nil {
				t.Fatal(err)
			}
			if got.code != 2 || len(result.Findings) != 0 {
				t.Fatalf("exit=%d findings=%d", got.code, len(result.Findings))
			}
			for _, na := range result.NotAssessed {
				if na.RuleID == id && na.Reason == "input_unparsed" && na.Path == ".vscode/settings.json" {
					return
				}
			}
			t.Fatalf("missing input_unparsed: %v", result.NotAssessed)
		})
	}
}
