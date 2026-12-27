// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	gocmp "github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanAssessesSelectorJoinRules: a built-in rule without a requires
// block and without a detector is assessed by the production path on its own
// true-positive fixtures: it reports a finding and is never rule_skipped.
// Selector rules with let bindings or a unit_has/unit_lacks join (SCN-101,
// SCN-103 and others) and branch rules, with or without let bindings, joins
// and severity cases, run on their plan, as the rule-test harness runs them
// (scan-engine §4.3). A user-scope case is scanned through the injected
// operating system of its case.yaml. A branch rule that reads the scan
// configuration must leave a rule_skipped record instead of a silent clean
// result; configSkipped names those rules.
func TestScanAssessesSelectorJoinRules(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	// The engine gives a rule no scan configuration yet, so in_config is
	// Unknown and a branch that needs it cannot be decided.
	configSkipped := []string{"SCN-109"}
	var readConfig []string
	var repoCases, userCases int
	for _, r := range set {
		// A requires block stays with rules.EvaluateContext, which checks it.
		if r.Requires != nil || r.Match.Detector != "" {
			continue
		}
		src, err := json.Marshal(r.Match.Branches)
		if err != nil {
			t.Fatal(err)
		}
		needsConfig := bytes.Contains(src, []byte(`"in_config"`))
		if needsConfig {
			readConfig = append(readConfig, r.ID)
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
				opts := engine.Options{Rules: []*rules.Rule{r}}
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
				if needsConfig {
					if !slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool { return n.RuleID == r.ID && n.Reason == "rule_skipped" }) {
						t.Errorf("%s has no rule_skipped record although it reads a configuration it was not given", r.ID)
					}
					return
				}
				if len(res.Findings) == 0 {
					t.Errorf("%s reports nothing on its true positive", r.ID)
				}
				for _, n := range res.NotAssessed {
					if n.RuleID == r.ID && n.Reason == "rule_skipped" {
						t.Errorf("%s is rule_skipped in %s %s: the production path did not assess it", r.ID, n.Unit, n.Path)
					}
				}
			})
		}
	}
	if diff := gocmp.Diff(configSkipped, readConfig); diff != "" {
		t.Errorf("branch rules left not assessed for want of a scan configuration (-want +got):\n%s", diff)
	}
	if repoCases == 0 || userCases == 0 {
		t.Errorf("%d repository and %d user cases scanned, want both", repoCases, userCases)
	}
}

// caseUserEnv is the user environment of a materialised user-scope case: the
// operating system of its case.yaml (linux by default), work/home as the
// home directory and work/managed as the file-system root.
func caseUserEnv(t *testing.T, caseDir, work string) *engine.UserEnv {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(caseDir, "case.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		OS string `yaml:"os"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	goos := cmp.Or(cfg.OS, "linux")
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
