// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// TestScanAssessesSelectorJoinRules: a built-in rule without a requires
// block and without a detector is assessed by the production path on its own
// true-positive fixtures: it reports a finding and is not rule_skipped, but
// where the case.yaml expects that (a value the scan cannot resolve).
// Selector rules with let bindings or a unit_has/unit_lacks join (SCN-101,
// SCN-103 and others) and branch rules, with or without let bindings, joins
// and severity cases, run on their plan, as the rule-test harness runs them
// (scan-engine §4.3). A user-scope case is scanned through the injected
// operating system of its case.yaml. No rule id is special-cased.
func TestScanAssessesSelectorJoinRules(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var repoCases, userCases int
	for _, r := range set {
		// A requires block stays with rules.EvaluateContext, which checks it.
		if r.Requires != nil || r.Match.Detector != "" {
			continue
		}
		for _, tc := range r.Tests {
			if tc.Kind != ruletest.KindTruePositive {
				continue
			}
			t.Run(r.ID+"/"+tc.Case, func(t *testing.T) {
				work := t.TempDir()
				c := ruletest.NewCase("../../../rules", r, tc)
				if _, err := ruletest.Verify(t.Context(), set, c, work); err != nil {
					t.Fatalf("materialise: %v", err)
				}
				opts := engine.Options{Rules: []*rules.Rule{r}, AllowLists: emptyAllowLists()}
				if _, err := os.Stat(filepath.Join(work, "acme-app")); errors.Is(err, fs.ErrNotExist) {
					userCases++
					opts.Scope, opts.User = "user", caseUserEnv(t, c.Dir, work)
				} else {
					repoCases++
					opts.Scope, opts.Paths, opts.Home = "repo", []string{filepath.Join(work, "acme-app")}, filepath.Join(work, "home")
				}
				res, err := engine.Scan(t.Context(), opts)
				if err != nil {
					t.Fatal(err)
				}
				if len(res.Findings) == 0 {
					t.Errorf("%s reports nothing on its true positive", r.ID)
				}
				expected := readCase(t, c.Dir).ExpectedNotAssessed
				for _, n := range res.NotAssessed {
					if n.RuleID == r.ID && n.Reason == "rule_skipped" && !slices.Contains(expected, r.ID+" "+n.Path+": rule_skipped") {
						t.Errorf("%s is rule_skipped in %s %s: the production path did not assess it", r.ID, n.Unit, n.Path)
					}
				}
			})
		}
	}
	if repoCases == 0 || userCases == 0 {
		t.Errorf("%d repository and %d user cases scanned, want both", repoCases, userCases)
	}
}

// emptyAllowLists is a scan configuration that sets no allow-list.
func emptyAllowLists() model.Value { return model.NewMap(nil, model.Loc{}) }

// caseConfig is what these tests read of a case.yaml.
type caseConfig struct {
	OS                  string   `yaml:"os"`
	ExpectedNotAssessed []string `yaml:"expected_not_assessed"`
}

// readCase reads the case.yaml of a case directory; a case may have none.
func readCase(t *testing.T, dir string) (cfg caseConfig) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "case.yaml"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// caseUserEnv is the user environment of a materialised user-scope case: the
// operating system of its case.yaml (linux by default), work/home as the
// home directory and work/managed as the file-system root.
func caseUserEnv(t *testing.T, caseDir, work string) *engine.UserEnv {
	t.Helper()
	goos := cmp.Or(readCase(t, caseDir).OS, "linux")
	home := map[string]string{"darwin": "/Volumes/Data/alice", "linux": "/home/alice", "windows": `C:\Profiles\alice`}[goos]
	root := map[string]string{"darwin": "Volumes/Data/alice", "linux": "home/alice", "windows": "C/Profiles/alice"}[goos]

	files := fstest.MapFS{root: {Mode: fs.ModeDir}}
	for dir, mount := range map[string]string{"home": root, "managed": "."} {
		src := os.DirFS(filepath.Join(work, dir))
		err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := fs.ReadFile(src, p)
			files[path.Join(mount, p)] = &fstest.MapFile{Data: data}
			return err
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	fsys := enginetest.DriveFS{FS: files}
	return &engine.UserEnv{
		Env: paths.Env{OS: goos, Home: home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: fsys.IsDir},
		FS:  fsys,
	}
}
