// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// TestEveryRuleRendersJSONAndSARIF scans one true-positive case of every
// built-in rule with the built binary and writes both formats in one run. A
// rule whose evidence or not_assessed reason does not fit the published
// output makes the scan exit 3; that must fail here and not first in the
// corpus scan of the determinism job. The JSON validates against scan-v1 and
// the rule is reported in both formats, or, for the rules of noFinding, is not
// assessed for the listed reason.
func TestEveryRuleRendersJSONAndSARIF(t *testing.T) {
	t.Parallel()
	// The rules whose case this scan does not decide, with the reason it
	// must give instead.
	noFinding := map[string]string{
		// The scan does not pass the allow-lists of its configuration to the
		// rules, so membership in trusted_marketplaces is unknown.
		"SCN-109": "rule_skipped",
		// The case needs --detect-versions, an installed client and a feed.
		"SCN-707": "requires_flag",
	}
	flags := map[string][]string{"SCN-710": {"--config-changed", ".secruna/scan.yaml"}}

	bin := buildBinary(t)
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("the catalogue has no rule")
	}
	for _, r := range all {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			src, scope := truePositiveCase(t, r)
			work := t.TempDir()
			repo := filepath.Join(work, "tree")
			for _, input := range []string{"tree", "home"} {
				if isDir(filepath.Join(src, input)) {
					copyFixtureTree(t, filepath.Join(src, input), filepath.Join(work, input))
				}
			}
			args := []string{
				"scan", "--scope", scope, "--deterministic", "--today", "2026-01-01", "--fail-on", "none",
				"--output", "json=out.json", "--output", "sarif=out.sarif",
			}
			args = append(args, flags[r.ID]...)
			if scope != "repo" {
				args = append(args, "--sarif-include-user")
				ownHome(t, filepath.Join(work, "home"))
			}
			if scope != "user" {
				gitRepo(t, repo, "app")
				writeFixtureIndex(t, src, repo)
				args = append(args, repo)
			}
			if got := runBinary(t, bin, work, args...); got.code != 0 {
				t.Fatalf("%s: exit %d, want 0; stderr: %s", src, got.code, got.stderr)
			}

			data, err := os.ReadFile(filepath.Join(work, "out.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate("scan-v1", data); err != nil {
				t.Errorf("%s: the JSON does not match scan-v1: %v", src, err)
			}
			var doc struct {
				Findings    []schema.Finding     `json:"findings"`
				NotAssessed []schema.NotAssessed `json:"not_assessed"`
			}
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			inJSON := slices.ContainsFunc(doc.Findings, func(f schema.Finding) bool { return f.RuleID == r.ID })
			skipped := noFinding[r.ID] != "" && slices.ContainsFunc(doc.NotAssessed, func(n schema.NotAssessed) bool {
				return n.RuleID == r.ID && n.Reason == noFinding[r.ID]
			})
			if !inJSON && !skipped {
				t.Errorf("%s: no finding of the rule in the JSON; not assessed: %+v", src, doc.NotAssessed)
			}

			data, err = os.ReadFile(filepath.Join(work, "out.sarif"))
			if err != nil {
				t.Fatal(err)
			}
			var log sarifLog
			if err := json.Unmarshal(data, &log); err != nil {
				t.Fatal(err)
			}
			inSARIF := false
			for _, run := range log.Runs {
				for _, res := range run.Results {
					inSARIF = inSARIF || res.RuleID == r.ID
				}
			}
			if inSARIF != inJSON {
				t.Errorf("%s: the rule is in the SARIF: %t, in the JSON: %t; want the same", src, inSARIF, inJSON)
			}
		})
	}
}

// truePositiveCase returns the directory and the scan scope of the first
// true-positive case of r that a scan of the built binary reaches: one with a
// tree/ (repo, or all when it has a home/ too) or else a home/ (user). A rule
// without one fails the test.
func truePositiveCase(t *testing.T, r *rules.Rule) (dir, scope string) {
	t.Helper()
	for _, input := range []string{"tree", "home"} {
		for _, c := range r.Tests {
			dir := filepath.Join("../../rules", r.ID+".tests", c.Case)
			if c.Kind != "true_positive" || !isDir(filepath.Join(dir, input)) {
				continue
			}
			switch {
			case input == "home":
				return dir, "user"
			case isDir(filepath.Join(dir, "home")):
				return dir, "all"
			}
			return dir, "repo"
		}
	}
	t.Fatalf("%s has no true-positive case with a tree/ or home/", r.ID)
	return "", ""
}

// ownHome replaces the home directory that the fixtures name, /home/alice,
// with home in every file below it, so that the paths in them exist.
func ownHome(t *testing.T, home string) {
	t.Helper()
	root := openRoot(t, home)
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := root.ReadFile(filepath.FromSlash(p))
		if err != nil {
			return err
		}
		return root.WriteFile(filepath.FromSlash(p), bytes.ReplaceAll(data, []byte("/home/alice"), []byte(filepath.ToSlash(home))), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func isDir(name string) bool {
	fi, err := os.Stat(name)
	return err == nil && fi.IsDir()
}
