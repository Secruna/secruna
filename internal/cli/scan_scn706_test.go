// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanSCN706 runs every golden case of SCN-706 through the built binary.
// Production evaluates the rule's branches, so its evidence
// comes from engine.Build, not from the golden harness's Plan.Fields
// (rules.TestProductionBranchRules). The git index of tree.git-index.yaml is
// written as the golden harness writes it; a case without one has no
// readable index and must be not_assessed git_state_unknown with no finding.
// Findings match expected.json (rule, severity, location, evidence subset),
// say that Scan does not replace a general secrets scanner, and the output
// holds no eight-character window of an expanded secret.
func TestScanSCN706(t *testing.T) {
	bin := buildBinary(t)
	const id = "SCN-706"
	dir := filepath.Join("../../rules", id+".tests")
	cases, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 8 {
		t.Fatalf("%s: fewer than eight fixtures", id)
	}
	for _, c := range cases {
		t.Run(c.Name(), func(t *testing.T) {
			repo := t.TempDir()
			src := filepath.Join(dir, c.Name())
			secrets := copyFixtureTree(t, filepath.Join(src, "tree"), repo)
			gitRepo(t, repo, "app")
			indexed := writeFixtureIndex(t, src, repo)
			data, err := os.ReadFile(filepath.Join(src, "expected.json"))
			if err != nil {
				t.Fatal(err)
			}
			var expected []schema.Finding
			if err := json.Unmarshal(data, &expected); err != nil {
				t.Fatal(err)
			}
			got := runBinary(t, bin, repo, "scan", repo, "--rule", id, "--output", "json", "--fail-on", "critical", "--today", "2026-11-26")
			for _, s := range secrets {
				for i := 0; i+8 <= len(s); i++ {
					if strings.Contains(got.stdout, s[i:i+8]) || strings.Contains(got.stderr, s[i:i+8]) {
						t.Fatalf("output holds an eight-character window of an expanded secret at offset %d", i)
					}
				}
			}
			result := copilotResult(t, got)
			if !indexed {
				if len(result.Findings) != 0 || !slices.ContainsFunc(result.NotAssessed, func(n schema.NotAssessed) bool {
					return n.RuleID == id && n.Reason == "git_state_unknown"
				}) {
					t.Fatalf("no index: findings=%d not assessed=%v, want none and git_state_unknown", len(result.Findings), result.NotAssessed)
				}
				return
			}
			if !result.Run.Complete || len(result.NotAssessed) != 0 {
				t.Fatalf("exit=%d run=%+v not assessed=%v", got.code, result.Run, result.NotAssessed)
			}
			if wantCode := min(len(expected), 1); got.code != wantCode {
				t.Errorf("exit=%d, want %d", got.code, wantCode)
			}
			if len(result.Findings) != len(expected) {
				t.Fatalf("findings=%d want=%d", len(result.Findings), len(expected))
			}
			byLocation := func(a, b schema.Finding) int {
				return cmp.Or(strings.Compare(a.Location.Path, b.Location.Path), cmp.Compare(a.Location.StartLine, b.Location.StartLine))
			}
			slices.SortFunc(result.Findings, byLocation)
			slices.SortFunc(expected, byLocation)
			for i, f := range result.Findings {
				want := expected[i]
				if f.RuleID != id || f.Severity != "critical" || f.Location.Path != want.Location.Path ||
					(want.Location.StartLine != 0 && f.Location.StartLine != want.Location.StartLine) {
					t.Fatalf("unexpected rule, severity or location: %+v, want %+v", f, want.Location)
				}
				var evidence, wantEvidence map[string]any
				if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(want.Evidence, &wantEvidence); err != nil {
					t.Fatal(err)
				}
				for key, value := range wantEvidence {
					if key == "severity_modifiers" {
						continue
					}
					if g := subsetOf(value, evidence[key]); !jsonEqual(value, g) {
						t.Errorf("evidence %s = %v, want %v", key, evidence[key], value)
					}
				}
				if !strings.Contains(f.Message, "does not replace a general secrets scanner") || strings.Contains(f.Message, "null") {
					t.Errorf("message %q", f.Message)
				}
			}
		})
	}
}

// writeFixtureIndex writes repo/.git/index from the case's
// tree.git-index.yaml, as the golden harness does, and reports whether the
// case has one.
func writeFixtureIndex(t *testing.T, src, repo string) bool {
	t.Helper()
	spec, err := os.ReadFile(filepath.Join(src, "tree.git-index.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := gitindex.ParseSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	files, err := gitindex.Synthesize(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "index"), files.Index, 0o600); err != nil {
		t.Fatal(err)
	}
	return true
}

// jsonEqual compares two decoded JSON values.
func jsonEqual(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(x) == string(y)
}
