// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestIntegrationUnits executes the CI step with the real CLI. Root-relative
// discovery must assess each integration, independently of its enclosing tree.
func TestIntegrationUnits(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	var script string
	for _, step := range workflow.Jobs["self-scan"].Steps {
		if step.Name == "Scan the integrations as separate units; nothing above info" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing integration scan step")
	}
	bin := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-o", bin, "../../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		name, bad string
		missing   bool
		committed bool
	}{
		{name: "clean units"},
		{name: "plugin root finding", bad: "claude-plugin"},
		{name: "action root finding", bad: "scan-action"},
		{name: "absent directories", missing: true},
		{name: "committed integrations", committed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, runner := t.TempDir(), t.TempDir()
			for _, dir := range []string{filepath.Join(root, ".git"), filepath.Join(runner, "self-scan")} {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			// Fix the date for feed selection while running the unmodified CI step.
			writeIntegrationFile(t, runner, "secruna", "#!/bin/sh\nexec \"$SELFSCAN_TEST_BINARY\" \"$@\" --today 2026-12-03\n")
			if err := os.Chmod(filepath.Join(runner, "secruna"), 0o750); err != nil {
				t.Fatal(err)
			}
			// These exclusions must never hide an integration's own input.
			writeIntegrationFile(t, root, ".secruna/scan.yaml", header+"walk:\n  exclude_paths: [\"integrations/**\"]\n")
			for _, name := range []string{"claude-plugin", "scan-action"} {
				if tc.missing {
					continue
				}
				url := "https://example.test/mcp"
				if name == tc.bad {
					url = "http://example.test/mcp"
				}
				writeIntegrationFile(t, root, "integrations/"+name+"/.mcp.json",
					`{"mcpServers":{"acme":{"type":"http","url":"`+url+`"}}}`)
				writeIntegrationFile(t, root, "integrations/"+name+"/.secruna/scan.yaml", header+"walk:\n  exclude_paths: [\"**\"]\n")
			}
			if tc.committed {
				root, err = filepath.Abs("../../..")
				if err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-euc", script)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + runner, "RUNNER_TEMP=" + runner, "SELFSCAN_TEST_BINARY=" + bin}
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			want := 0
			if tc.bad != "" {
				want = 1
			}
			if code != want {
				t.Fatalf("integration step exit %d, want %d\n%s", code, want, out)
			}
			names := []string{"claude-plugin", "scan-action"}
			if tc.committed {
				names = append(names, "ci")
			}
			for _, name := range names {
				if tc.missing {
					if !strings.Contains(string(out), "integrations/"+name+" does not exist yet; skipped") {
						t.Errorf("missing skip message for %s", name)
					}
					continue
				}
				if tc.bad != "" && name != tc.bad {
					continue
				}
				report, err := os.ReadFile(filepath.Join(runner, "self-scan", name+".md"))
				if err != nil {
					t.Fatal(err)
				}
				wants := []string{"local/" + name}
				if !tc.committed {
					wants = append(wants, ".mcp.json")
				}
				for _, want := range wants {
					if !strings.Contains(string(report), want) {
						t.Errorf("%s report lacks %q", name, want)
					}
				}
				if tc.bad != "" && !strings.Contains(string(report), "SCN-504") {
					t.Error("dangerous root MCP server was not reported")
				}
				t.Logf("%s: separate unit present in report", name)
			}
			t.Logf("integration step exit %d (expected %d)", code, want)
		})
	}
}

func writeIntegrationFile(t *testing.T, root, name, data string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
