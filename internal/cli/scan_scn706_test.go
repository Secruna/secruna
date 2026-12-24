// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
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
// Findings match expected.json (rule, severity, location, evidence; an
// expected null must be present as null), hold no evidence field beyond the
// rule's own (checkEvidenceFields), carry secret.sha256_8 of an expanded
// secret where a summary is expected, say that Scan does not replace a
// general secrets scanner, and the output holds no eight-character window of
// an expanded secret.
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
				checkEvidenceFields(t, evidence)
				for key, value := range wantEvidence {
					// The engine omits an empty list of modifiers;
					// checkEvidenceFields refuses any other.
					if key == "severity_modifiers" && jsonEqual(value, []any{}) {
						continue
					}
					// An expected null must be a present null: an absent
					// field would otherwise compare equal to it.
					g, present := evidence[key]
					if !present {
						t.Errorf("evidence %s is absent, want %v", key, value)
						continue
					}
					if g := subsetOf(value, g); !jsonEqual(value, g) {
						t.Errorf("evidence %s = %v, want %v", key, evidence[key], value)
					}
				}
				checkSecretHash(t, evidence["secret"], wantEvidence["secret"], secrets)
				if !strings.Contains(f.Message, "does not replace a general secrets scanner") || strings.Contains(f.Message, "null") {
					t.Errorf("message %q", f.Message)
				}
			}
		})
	}
}

// checkEvidenceFields: a finding holds exactly the evidence fields of the
// rule and, in a secret summary, exactly the fields of the summary, so a field
// that expected.json does not name cannot pass unseen. The rule changes no
// severity: severity_modifiers is refused like any other field. git_tracked is
// always true, because the rule reports tracked files only.
func checkEvidenceFields(t *testing.T, evidence map[string]any) {
	t.Helper()
	if got, want := slices.Sorted(maps.Keys(evidence)), []string{"file", "git_tracked", "kind", "secret", "variable"}; !slices.Equal(got, want) {
		t.Errorf("evidence fields = %v, want %v", got, want)
	}
	if evidence["git_tracked"] != true {
		t.Errorf("evidence git_tracked = %v, want true", evidence["git_tracked"])
	}
	summary, ok := evidence["secret"].(map[string]any)
	if !ok {
		return
	}
	if got, want := slices.Sorted(maps.Keys(summary)), []string{"length", "pattern", "prefix4", "sha256_8"}; !slices.Equal(got, want) {
		t.Errorf("secret summary fields = %v, want %v", got, want)
	}
}

// checkSecretHash: where a secret summary is expected, the finding carries
// secret.sha256_8, the first eight hexadecimal characters of the SHA-256 of
// one of the case's expanded secrets (FR-1.8); where null is expected, the
// summary is null and carries no hash.
func checkSecretHash(t *testing.T, got, want any, secrets []string) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("secret = %v, want null", got)
		}
		return
	}
	summary, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("secret = %v, want a summary", got)
	}
	hash, _ := summary["sha256_8"].(string)
	for _, s := range secrets {
		sum := sha256.Sum256([]byte(s))
		if hash == hex.EncodeToString(sum[:4]) {
			return
		}
	}
	t.Errorf("secret.sha256_8 = %q, want the first 8 hex characters of the SHA-256 of an expanded secret", hash)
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
