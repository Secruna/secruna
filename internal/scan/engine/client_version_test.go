// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/schema"
)

// TestScanClientVersionAdvisory: through Scan with the
// catalogue's SCN-707 and SCN-503 (both ASI04) and a feed, SCN-707 is
// not_assessed requires_flag without --detect-versions and ASI04 reads
// partially_assessed. With the flag and no detectable client version, SCN-707
// is still not assessed (never "no finding"), now for the client's file.
func TestScanClientVersionAdvisory(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	var run []*rules.Rule
	var infos []report.RuleInfo

	for _, r := range all {
		if r.ID == "SCN-503" || r.ID == "SCN-707" {
			run = append(run, r)
			infos = append(infos, report.RuleInfo{ID: r.ID, ASI: r.ASI})
		}
	}

	if len(run) != 2 {
		t.Fatalf("catalogue rules SCN-503 and SCN-707: found %d", len(run))
	}

	repo := workTree(t)
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// The entry makes SCN-503 assessed: a feed without entries compares nothing.
	feed := &rules.Feed{Version: 3, PublishedAt: "2026-11-20T08:00:00.000Z", Entries: []rules.FeedEntry{{
		ID: "SKB-2025-0001", Kind: "malicious", Status: "active", SourceURLs: []string{"https://advisories.example.com/x"},
		Match: []rules.FeedCondition{{Type: "url_host", Host: "mcp.evil.example"}},
	}}, ClientAdvisories: []rules.ClientAdvisory{{
		Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: "1.0.111", Severity: "high", SourceURL: "https://advisories.example.com/a",
	}}}

	without, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: run, Feed: feed, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if !requiresFlag(without) || len(without.Findings) != 0 {
		t.Fatalf("without the flag: not assessed %+v, findings %d; want SCN-707 requires_flag and no finding", without.NotAssessed, len(without.Findings))
	}

	units := make([]string, 0, len(without.Units))
	for _, u := range without.Units {
		units = append(units, u.ID)
	}

	cov := report.Coverage(report.CoverageInput{Rules: infos, NotAssessed: without.NotAssessed, Units: units, Complete: without.Complete})
	if got := cov["ASI04"]; got.Status != "partially_assessed" || !slices.Equal(got.RulesNotAssessed, []string{"SCN-707"}) {
		t.Errorf("ASI04 = %+v, want partially_assessed with SCN-707 not assessed", got)
	}

	with, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: run, Feed: feed, DetectVersions: true, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if requiresFlag(with) || len(with.Findings) != 0 || !slices.ContainsFunc(with.NotAssessed, func(na schema.NotAssessed) bool {
		return na.RuleID == "SCN-707" && na.Path == ".claude/settings.json"
	}) {
		t.Errorf("with the flag and no version: not assessed %+v, findings %d; want SCN-707 not assessed for .claude/settings.json", with.NotAssessed, len(with.Findings))
	}
}

// hostFS is the user file system of the process: absolute host paths, links
// followed, as the user walk of a real run reads them.
type hostFS struct{}

func (hostFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	d, err := os.Open(name)
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}
	defer func() { _ = d.Close() }()
	return d.ReadDir(n) //nolint:wrapcheck // the walker classifies fs errors
}

func (hostFS) Lstat(name string) (fs.FileInfo, error) { return os.Stat(name) } //nolint:wrapcheck // the walker classifies fs errors

func (hostFS) Open(name string) (io.ReadCloser, error) { return os.Open(name) } //nolint:wrapcheck // the walker classifies fs errors

func (hostFS) isDir(name string) bool {
	fi, err := os.Stat(name)
	return err == nil && fi.IsDir()
}

// claudeRunner answers with the output a real claude prints for --version:
// the version followed by " (Claude Code)".
type claudeRunner struct{ version string }

func (r claudeRunner) Run(context.Context, string, []string, []string) ([]byte, error) {
	return []byte(r.version + " (Claude Code)\n"), nil
}

// TestScanClientVersionUserScope: a client detected in the home directory
// (--scope user) whose program prints its real --version output reaches
// SCN-707 as a parsed version: below fixed_in is one high finding located at
// the home configuration file, equal to fixed_in is no finding and nothing
// not assessed. The suffix the program prints is not "version not recognised".
// With --scope all the repository unit reports its own client node too.
func TestScanClientVersionUserScope(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	run := slices.DeleteFunc(all, func(r *rules.Rule) bool { return r.ID != "SCN-707" })
	if len(run) != 1 {
		t.Fatalf("catalogue rule SCN-707: found %d", len(run))
	}

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, clientFile("claude")), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	// The home is a real directory with every user root of this operating
	// system: the detector runs a program only when it can verify that the
	// program is outside every scanned root, and a root it cannot stat
	// refuses the run.
	home := t.TempDir()
	env := paths.Env{OS: runtime.GOOS, Home: home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: hostFS{}.isDir}
	resolver, err := paths.New(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range resolver.Roots() {
		if err := os.MkdirAll(root.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	feed := &rules.Feed{Version: 3, PublishedAt: "2026-11-20T08:00:00.000Z", ClientAdvisories: []rules.ClientAdvisory{{
		Client: "claude-code", AdvisoryID: "GHSA-aaaa-bbbb-cccc", FixedIn: "1.0.111", Severity: "high", SourceURL: "https://advisories.example.com/a",
	}}}

	scan := func(version, scope string, repos ...string) Result {
		t.Helper()

		det := versions.NewDetector(versions.Options{
			Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
			Runner: claudeRunner{version},
		})

		res, err := Scan(t.Context(), Options{
			Scope: scope, Paths: repos, Rules: run, Feed: feed, DetectVersions: true, Detector: det,
			User: &UserEnv{Env: env, FS: hostFS{}},
		})
		if err != nil {
			t.Fatal(err)
		}

		return res
	}

	below := scan("1.0.110", "user")
	if len(below.Findings) != 1 || below.Findings[0].RuleID != "SCN-707" || below.Findings[0].Severity != "high" {
		t.Fatalf("1.0.110: findings %+v, not assessed %+v; want one high SCN-707 finding", below.Findings, below.NotAssessed)
	}

	if got := below.Findings[0].Location.Path; got != "~/.claude/settings.json" {
		t.Errorf("1.0.110: location %q, want the home configuration file", got)
	}

	if fixed := scan("1.0.111", "user"); len(fixed.Findings) != 0 || slices.ContainsFunc(fixed.NotAssessed, func(na schema.NotAssessed) bool {
		return na.RuleID == "SCN-707"
	}) {
		t.Errorf("1.0.111: findings %+v, not assessed %+v; want no finding and SCN-707 assessed", fixed.Findings, fixed.NotAssessed)
	}

	// A client that is also configured in a scanned repository is one finding
	// in each unit, located at that unit's own file and with its own
	// fingerprint: neither unit reads as clean because the other reports it.
	repo := workTree(t)
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	both := scan("1.0.110", "all", repo).Findings
	if len(both) != 2 || both[0].Unit == both[1].Unit || both[0].Fingerprint == both[1].Fingerprint {
		t.Fatalf("--scope all: findings %+v, want one in each unit with its own fingerprint", both)
	}
	at := []string{both[0].Location.Path, both[1].Location.Path}
	slices.Sort(at)
	if !slices.Equal(at, []string{".claude/settings.json", "~/.claude/settings.json"}) {
		t.Errorf("--scope all: locations %q, want the file of each unit", at)
	}
}
