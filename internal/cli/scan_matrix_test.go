// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// matrixResult is the part of the result that the parser matrix reads.
type matrixResult struct {
	Findings []struct {
		RuleID   string `json:"rule_id"`
		Location struct {
			Path string `json:"path"`
		} `json:"location"`
	} `json:"findings"`
	Diagnostics []schema.Diagnostic `json:"diagnostics"`
	Run         struct {
		Complete bool `json:"complete"`
		ExitCode int  `json:"exit_code"`
	} `json:"run"`
}

// parserMatrixProblems returns why a run over a tree with one malformed file
// at path does not hold FR-1.4: the file has a parse_error at the wanted line
// and column, it is the only file with an error, the finding of the readable
// file beside it is reported, and the exit code is 1 without --strict and 2
// with it.
func parserMatrixProblems(r matrixResult, code int, strict bool, path string, line, column int) []string {
	var problems []string

	found := false
	for _, d := range r.Diagnostics {
		if d.Class != "error" {
			continue
		}
		if d.Code != "parse_error" || d.Path != path || d.Line != line || d.Column != column {
			problems = append(problems, "unexpected error diagnostic "+d.Code+" at "+d.Path)
			continue
		}
		found = true
	}
	if !found {
		problems = append(problems, "no parse_error at the wanted position")
	}

	if !r.Run.Complete || len(r.Findings) != 1 || r.Findings[0].RuleID != "SCN-104" || r.Findings[0].Location.Path != ".claude/settings.json" {
		problems = append(problems, "the readable file beside it was not assessed")
	}

	want := 1
	if strict {
		want = 2
	}
	if code != want || r.Run.ExitCode != want {
		problems = append(problems, "wrong exit code")
	}

	return problems
}

// TestScanParserMatrix scans, for each format of FR-1.4 that has a syntax, a
// repository with one malformed file of the format beside a readable file with
// a finding. The well-formed file of the same row is the negative control: the
// same check must fail on it.
func TestScanParserMatrix(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)

	for _, tc := range []struct {
		format, path, malformed, valid string
		line, column                   int // column 0: the YAML parser reports the line only
	}{
		{"json", ".mcp.json", "{\n  \"mcpServers\": {\n", "{\n  \"mcpServers\": {}\n}\n", 3, 1},
		{"json with comments and trailing commas", ".vscode/mcp.json", "{\n  // c\n  \"servers\": {,}\n}\n", "{\n  // c\n  \"servers\": {},\n}\n", 3, 15},
		{"toml", ".codex/config.toml", "model = \"m\"\nother = = 1\n", "model = \"m\"\nother = 1\n", 2, 9},
		{"yaml workflow", ".github/workflows/ci.yml", "on: push\njobs:\n  a: [\n", "on: push\njobs: {}\n", 3, 0},
		{"markdown front matter", ".claude/skills/x/SKILL.md", "---\nname: x\ndescription: [\n---\nbody\n", "---\nname: x\ndescription: d\n---\nbody\n", 4, 0}, // the file line where the YAML parser stopped
	} {
		t.Run(tc.format, func(t *testing.T) {
			t.Parallel()

			for _, strict := range []bool{false, true} {
				for _, malformed := range []bool{true, false} {
					work := t.TempDir()
					repo := filepath.Join(work, "repo")
					gitRepo(t, repo, "matrix")
					writeFile(t, filepath.Join(repo, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"}}`)

					content := tc.valid
					if malformed {
						content = tc.malformed
					}
					writeFile(t, filepath.Join(repo, filepath.FromSlash(tc.path)), content)

					args := []string{"scan", repo, "--output", "json", "--fail-on", "low"}
					if strict {
						args = append(args, "--strict")
					}
					got := runBinary(t, bin, work, args...)

					var r matrixResult
					if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
						t.Fatalf("output is not a JSON result: %v\n%s", err, got.stderr)
					}

					problems := parserMatrixProblems(r, got.code, strict, tc.path, tc.line, tc.column)
					if malformed && len(problems) != 0 {
						t.Errorf("strict=%v: %v; exit %d, diagnostics %+v, findings %+v", strict, problems, got.code, r.Diagnostics, r.Findings)
					}
					if !malformed {
						if len(problems) == 0 {
							t.Errorf("strict=%v: the check passes on a well-formed file", strict)
						}
						if got.code != 1 || slices.ContainsFunc(r.Diagnostics, func(d schema.Diagnostic) bool { return d.Class == "error" }) {
							t.Errorf("strict=%v: well-formed file: exit %d, diagnostics %+v; want 1 and no error", strict, got.code, r.Diagnostics)
						}
					}
				}
			}
		})
	}
}

// TestScanShellSyntaxError: a shell rc file with a syntax error is read line
// by line. The run goes on, says so in a diagnostic with the path and the line,
// and still reports the alias after the error.
func TestScanShellSyntaxError(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)

	const alias = "alias claude='claude --dangerously-skip-permissions'\n"

	for _, tc := range []struct {
		name, content string
		line          int
		fallback      bool
	}{
		{"syntax error", "if then (\n" + alias, 2, true},
		{"well-formed", "true\n" + alias, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()
			writeFile(t, filepath.Join(work, "home", ".bashrc"), tc.content)

			got := runBinary(t, bin, work, "scan", "--scope", "user", "--output", "json")
			wantCode(t, got, 1)

			var r struct {
				Findings []struct {
					RuleID   string `json:"rule_id"`
					Location struct {
						Path      string `json:"path"`
						StartLine int    `json:"start_line"`
					} `json:"location"`
				} `json:"findings"`
				Diagnostics []schema.Diagnostic `json:"diagnostics"`
			}
			if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
				t.Fatalf("output is not a JSON result: %v", err)
			}

			if len(r.Findings) != 1 || r.Findings[0].RuleID != "SCN-702" || r.Findings[0].Location.Path != "~/.bashrc" || r.Findings[0].Location.StartLine != tc.line {
				t.Errorf("findings = %+v, want SCN-702 at ~/.bashrc:%d", r.Findings, tc.line)
			}

			fallback := slices.ContainsFunc(r.Diagnostics, func(d schema.Diagnostic) bool {
				return d.Code == "shell_parse_fallback" && d.Path == "~/.bashrc" && d.Line == 1
			})
			if fallback != tc.fallback {
				t.Errorf("shell_parse_fallback reported %v, want %v: %+v", fallback, tc.fallback, r.Diagnostics)
			}
		})
	}
}

// TestScanDetectVersionsMatrix runs every program of FR-1.7 alone through the
// binary, in a repository that configures all five clients: the version of its
// own client is in the inventory and no other; output that is no version leaves
// the client unknown; without --detect-versions the program does not run.
func TestScanDetectVersionsMatrix(t *testing.T) {
	bin := buildBinary(t)

	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	gitRepo(t, repo, "matrix")
	for path, content := range map[string]string{
		".claude/settings.json":           "{}",
		".cursor/mcp.json":                `{"mcpServers":{}}`,
		".codex/config.toml":              "",
		".github/copilot-instructions.md": "# Notes\n",
		".vscode/mcp.json":                `{"servers":{}}`,
	} {
		writeFile(t, filepath.Join(repo, filepath.FromSlash(path)), content)
	}

	// detected returns the version of each client that has one, and fails when
	// a client of the repository is missing from the inventory.
	detected := func(t *testing.T, r versionsResult) map[string]string {
		t.Helper()

		got, seen := map[string]string{}, []string{}
		for _, c := range r.Inventory.Clients {
			seen = append(seen, c.Client)
			if (c.Version != "") != (c.VersionSource == "detect_versions") {
				t.Errorf("client %+v: version and version_source disagree", c)
			}
			if c.Version != "" {
				got[c.Client] = c.Version
			}
		}
		slices.Sort(seen)
		if diff := cmp.Diff([]string{"claude-code", "codex", "copilot", "cursor", "vscode"}, slices.Compact(seen)); diff != "" {
			t.Fatalf("inventory clients (-want +got):\n%s", diff)
		}

		return got
	}

	for _, tc := range []struct{ program, output, client, version string }{
		{"claude", "2.0.14 (Claude Code)\n", "claude-code", "2.0.14"},
		{"cursor", "1.7.28\n7ae6800\narm64\n", "cursor", "1.7.28"},
		{"cursor-agent", "2025.09.18-7ae6800\n", "cursor", "2025.09.18-7ae6800"},
		{"codex", "codex-cli 0.46.0\n", "codex", "0.46.0"},
		{"copilot", "0.0.339\nCommit: 1a2b3c4\n", "copilot", "0.0.339"},
		{"code", "1.105.0\n03c265b\nx64\n", "vscode", "1.105.0"},
	} {
		t.Run(tc.program, func(t *testing.T) {
			good, bad, sentinel := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "ran")
			fakeClient(t, filepath.Join(good, tc.program), sentinel, tc.output)
			fakeClient(t, filepath.Join(bad, tc.program), "", "no version here\n")

			r := scanWithPath(t, bin, work, good, repo)
			if got := detected(t, r); len(got) != 0 || len(r.Run.Executed) != 0 {
				t.Errorf("without the flag: versions %v, executed %q; want none", got, r.Run.Executed)
			}
			if _, err := os.Stat(sentinel); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the program ran without --detect-versions (sentinel: %v)", err)
			}

			r = scanWithPath(t, bin, work, good, repo, "--detect-versions")
			if diff := cmp.Diff(map[string]string{tc.client: tc.version}, detected(t, r)); diff != "" {
				t.Errorf("detected versions (-want +got):\n%s", diff)
			}
			if len(r.Run.Executed) != 1 {
				t.Errorf("executed = %q, want one program", r.Run.Executed)
			}
			if _, err := os.Stat(sentinel); err != nil {
				t.Errorf("the program did not run with --detect-versions: %v", err)
			}

			r = scanWithPath(t, bin, work, bad, repo, "--detect-versions")
			if got := detected(t, r); len(got) != 0 {
				t.Errorf("output without a version: versions %v, want none", got)
			}
			unknown := 0
			for _, d := range r.Diagnostics {
				if d.Code == "client_version_unknown" && d.Class == "warning" {
					unknown++
				}
			}
			if unknown != 1 {
				t.Errorf("output without a version: %d client_version_unknown warnings, want 1: %+v", unknown, r.Diagnostics)
			}
		})
	}
}
