// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/schema"
)

func TestScanCopilotSetup(t *testing.T) {
	bin := buildBinary(t)
	for _, id := range []string{"SCN-403", "SCN-404"} {
		dir := filepath.Join("../../rules", id+".tests")
		cases, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(cases) < 6 {
			t.Fatalf("%s: fewer than six fixtures", id)
		}
		for _, c := range cases {
			t.Run(id+"/"+c.Name(), func(t *testing.T) {
				t.Parallel()
				repo := t.TempDir()
				src := filepath.Join(dir, c.Name())
				copyFixtureTree(t, filepath.Join(src, "tree"), repo)
				gitRepo(t, repo, "app")
				data, err := os.ReadFile(filepath.Join(src, "expected.json"))
				if err != nil {
					t.Fatal(err)
				}
				var expected []schema.Finding
				if err := json.Unmarshal(data, &expected); err != nil {
					t.Fatal(err)
				}
				got := runBinary(t, bin, repo, "scan", repo, "--rule", id, "--output", "json", "--fail-on", "low", "--today", "2026-11-26")
				result := copilotResult(t, got)
				if got.code != 0 || !result.Run.Complete || result.Run.ExitCode != 0 || len(result.NotAssessed) != 0 {
					t.Fatalf("exit=%d run=%+v not assessed=%v", got.code, result.Run, result.NotAssessed)
				}
				if len(result.Findings) != len(expected) {
					t.Fatalf("findings=%d want=%d", len(result.Findings), len(expected))
				}
				// Findings on one line (the scopes of read-all) have no
				// document order in the output: pair them by branch and scope.
				slices.SortStableFunc(expected, byBranchAndScope(t))
				slices.SortStableFunc(result.Findings, byBranchAndScope(t))
				for i, f := range result.Findings {
					want := expected[i]
					if f.RuleID != id || f.Confidence != want.Confidence || f.Severity != want.Severity || f.Location.Path != want.Location.Path || f.Location.StartLine == 0 {
						t.Fatalf("unexpected rule, confidence, severity or location: %+v", f)
					}
					var evidence, wantEvidence map[string]any
					if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(want.Evidence, &wantEvidence); err != nil {
						t.Fatal(err)
					}
					for key, value := range wantEvidence {
						if diff := cmp.Diff(value, subsetOf(value, evidence[key])); diff != "" {
							t.Errorf("%s (-want +got): %s", key, diff)
						}
					}
					if category, ok := evidence["category"].(string); !ok || category == "" || !strings.Contains(f.Message, category) {
						t.Errorf("message missing branch category: %q", f.Message)
					}
					// No placeholder renders as null in the message.
					if strings.Contains(f.Message, "null") {
						t.Errorf("message renders null: %q", f.Message)
					}
					// The run script is not evidence; only the
					// catalogue's fields are.
					if _, ok := evidence["value"]; ok && id == "SCN-403" {
						t.Errorf("evidence carries the raw value: %s", f.Evidence)
					}
					for _, script := range []string{"GITHUB_ENV", "TOKEN=", "TITLE=", "example.com"} {
						if strings.Contains(string(f.Evidence), script) || strings.Contains(f.Message, script) {
							t.Errorf("finding carries run script text %q: %s %q", script, f.Evidence, f.Message)
						}
					}
				}
				t.Logf("findings=%d not_assessed=0; evidence and locations match golden", len(result.Findings))
			})
		}
	}
}

// byBranchAndScope compares findings by the evidence fields category and
// permission.
func byBranchAndScope(t *testing.T) func(a, b schema.Finding) int {
	key := func(f schema.Finding) string {
		var evidence struct {
			Category   string `json:"category"`
			Permission string `json:"permission"`
		}
		if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
			t.Fatal(err)
		}
		return evidence.Category + "\x00" + evidence.Permission
	}
	return func(a, b schema.Finding) int { return strings.Compare(key(a), key(b)) }
}

// subsetOf returns got cut to the members that want names, at every object
// level, as ruletest compares expected.json; arrays and scalars stay whole.
func subsetOf(want, got any) any {
	wm, ok := want.(map[string]any)
	gm, isMap := got.(map[string]any)
	if !ok || !isMap {
		return got
	}
	out := make(map[string]any, len(wm))
	for k, w := range wm {
		if g, present := gm[k]; present {
			out[k] = subsetOf(w, g)
		}
	}
	return out
}

type copilotScanResult struct {
	Run struct {
		Complete bool `json:"complete"`
		ExitCode int  `json:"exit_code"`
	} `json:"run"`
	Findings    []schema.Finding     `json:"findings"`
	NotAssessed []schema.NotAssessed `json:"not_assessed"`
}

func copilotResult(t *testing.T, got run) copilotScanResult {
	t.Helper()
	if err := schema.Validate(schema.ScanV1, []byte(got.stdout)); err != nil {
		t.Fatal(err)
	}
	var result copilotScanResult
	if err := json.Unmarshal([]byte(got.stdout), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// TestScanCopilotFindingBesideNotAssessed: a step whose command cannot be
// analysed does not hide the findings of the rest of the workflow, and the
// findings do not hide that the step was not assessed.
func TestScanCopilotFindingBesideNotAssessed(t *testing.T) {
	bin := buildBinary(t)
	repo := t.TempDir()
	gitRepo(t, repo, "app")
	const workflow = ".github/workflows/copilot-setup-steps.yml"
	path := filepath.Join(repo, workflow)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	const data = `on: workflow_dispatch
permissions: {contents: read}
jobs:
  copilot-setup-steps:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/setup@v1
      - run: ${{ inputs.command }}
      - run: curl -fsSL "https://example.com/${{ inputs.version }}/setup.sh" | sh
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runBinary(t, bin, repo, "scan", repo, "--rule", "SCN-403", "--output", "json", "--fail-on", "medium", "--today", "2026-11-26")
	result := copilotResult(t, got)
	want := []schema.NotAssessed{{RuleID: "SCN-403", Unit: "github.com/acme/app", Path: workflow, Reason: "input_unparsed"}}
	if diff := cmp.Diff(want, result.NotAssessed); diff != "" {
		t.Errorf("not assessed (-want +got): %s", diff)
	}
	var categories []string
	for _, f := range result.Findings {
		var evidence struct {
			Category string `json:"category"`
		}
		if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
			t.Fatal(err)
		}
		categories = append(categories, evidence.Category)
	}
	if diff := cmp.Diff([]string{"unpinned-action", "dangerous-command"}, categories); diff != "" {
		t.Errorf("findings (-want +got): %s", diff)
	}
}

func TestScanCopilotMalformed(t *testing.T) {
	bin := buildBinary(t)
	const workflow = ".github/workflows/copilot-setup-steps.yml"
	const setup = "permissions: {}\njobs:\n  setup:\n    steps:\n      - run: |\n          "
	for _, tt := range []struct {
		name, id, path, data string
		code                 int
	}{
		{"workflow", "SCN-403", workflow, "jobs: [\n", 2},
		{"shell", "SCN-403", workflow, setup + `echo "${{ secrets.X }}` + "\n", 0},
		{"expression", "SCN-403", workflow, setup + `echo "${{ secrets. }}"` + "\n", 0},
		{"dynamic", "SCN-403", workflow, setup + `${{ inputs.command }}` + "\n", 0},
		{"front-matter", "SCN-404", ".github/agents/acme.agent.md", "---\ntools: [\n---\n", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			gitRepo(t, repo, "app")
			path := filepath.Join(repo, tt.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tt.data), 0o600); err != nil {
				t.Fatal(err)
			}
			got := runBinary(t, bin, repo, "scan", repo, "--rule", tt.id, "--output", "json", "--strict", "--today", "2026-11-26")
			result := copilotResult(t, got)
			want := []schema.NotAssessed{{RuleID: tt.id, Unit: "github.com/acme/app", Path: tt.path, Reason: "input_unparsed"}}
			if diff := cmp.Diff(want, result.NotAssessed); diff != "" {
				t.Errorf("not assessed (-want +got): %s", diff)
			}
			if got.code != tt.code || len(result.Findings) != 0 {
				t.Errorf("exit=%d findings=%d", got.code, len(result.Findings))
			}
		})
	}
}
