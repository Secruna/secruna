// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// ruleFixtures are the files of the true-positive cases of the built-in
// rule tests, at their repository paths. A path that several cases hold is
// planted once per content; a simulated repository gets one of them.
func ruleFixtures(t *testing.T) []ghsim.File {
	t.Helper()

	trees, err := filepath.Glob(filepath.FromSlash("../../../rules/SCN-*.tests/tp-*/tree"))
	if err != nil || len(trees) < 50 {
		t.Fatalf("rule test trees: %d found, error %v", len(trees), err)
	}

	var out []ghsim.File

	for _, tree := range trees {
		fsys := os.DirFS(tree)

		err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}

			parts := strings.Split(p, "/")
			for i, s := range parts {
				if rest, ok := strings.CutPrefix(s, "dot-"); ok {
					parts[i] = "." + rest
				}
			}

			content, err := fs.ReadFile(fsys, p)
			out = append(out, ghsim.File{Path: strings.Join(parts, "/"), Content: content})

			return err
		})
		if err != nil {
			t.Fatalf("read %s: %v", tree, err)
		}
	}

	return out
}

// simulated is the organisation acme of the simulator and a client that
// reaches it in process, on a clock that only the simulator moves.
func simulated(t *testing.T, cfg ghsim.Config) *github.Client {
	t.Helper()

	clock := ghsim.NewClock(time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC))
	cfg.Org, cfg.Clock, cfg.PrimaryLimit = "acme", clock, 5000

	sim, err := ghsim.New(cfg)
	if err != nil {
		t.Fatalf("ghsim.New: %v", err)
	}

	c, err := github.New(github.Config{
		LookupEnv: func(name string) (string, bool) { return "token-of-the-test", name == "GITHUB_TOKEN" },
		Transport: sim, // in process: no socket
		Now:       clock.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			clock.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}

	return c
}

// checkoutOf writes the default branch of a repository into a new
// directory as a clone would have it: every file of the tree, the origin
// remote, and an index that tracks every file.
func checkoutOf(t *testing.T, c *github.Client, r github.Repo) string {
	t.Helper()

	tree, err := c.Tree(t.Context(), r)
	if err != nil {
		t.Fatalf("tree of %s: %v", r.Name, err)
	}

	modes := map[string]fs.FileMode{}

	for _, e := range tree.Entries {
		if e.Type == "blob" {
			modes[e.Path] = 0o644
			if e.Mode == "100755" {
				modes[e.Path] = 0o755
			}
		}
	}

	paths := slices.Sorted(func(yield func(string) bool) {
		for p := range modes {
			if !yield(p) {
				return
			}
		}
	})

	blobs, err := c.Blobs(t.Context(), r, r.DefaultBranch, paths)
	if err != nil || len(blobs) != len(paths) {
		t.Fatalf("blobs of %s: %d of %d, error %v", r.Name, len(blobs), len(paths), err)
	}

	dir := t.TempDir()
	write := func(name string, content []byte, mode fs.FileMode) {
		name = filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(name, content, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
	}

	for _, p := range paths {
		write(p, blobs[p], modes[p])
	}

	index, err := gitindex.Synthesize(gitindex.Spec{Tracked: paths})
	if err != nil {
		t.Fatalf("index of %s: %v", r.Name, err)
	}

	write(".git/index", index.Index, 0o644)
	write(".git/config", []byte("[remote \"origin\"]\n\turl = https://github.com/"+r.Owner+"/"+r.Name+".git\n"), 0o644)

	return dir
}

// notLocal are the rules that organisation mode reports as not assessed;
// the comparison with a local scan leaves out exactly these.
func notLocal(id string) bool { return id == "SCN-304" || id == "SCN-707" }

// overBudget reports a record of a wall-time budget that ran out: a parse
// or a detector that did not finish in time. The load of the machine
// decides these, not the repository, and the scan fails closed on them.
func overBudget(na []schema.NotAssessed, diags []schema.Diagnostic) bool {
	return slices.ContainsFunc(na, func(n schema.NotAssessed) bool { return n.Reason == "detector_error" }) ||
		slices.ContainsFunc(diags, func(d schema.Diagnostic) bool { return d.Code == "parse_timeout" })
}

// attempts bounds how often a scan that ran over a wall-time budget is run
// again before its result is taken as it is. A rule takes at most a tenth
// of its budget on an idle machine, so only a heavily loaded one gets here.
const attempts = 8

// settled is the pipeline of organisation mode, run again while a
// wall-time budget ran out.
func settled(opts Options) github.Pipeline {
	p := GitHubPipeline(opts)

	return func(ctx context.Context, u github.Unit) (res github.RepoResult, err error) {
		for range attempts {
			if res, err = p(ctx, u); err != nil || !overBudget(res.NotAssessed, res.Diagnostics) {
				break
			}
		}

		return res, err
	}
}

// settledScan is a local scan, run again while a wall-time budget ran out.
func settledScan(t *testing.T, opts Options) (res Result) {
	t.Helper()

	for range attempts {
		var err error
		if res, err = Scan(t.Context(), opts); err != nil {
			t.Fatalf("local scan: %v", err)
		}

		if !overBudget(res.NotAssessed, res.Diagnostics) {
			break
		}
	}

	return res
}

// TestGitHubFindingsEqualALocalScan: for every repository of a simulated
// organisation, organisation mode reports the findings that a local scan of
// a checkout of the same files reports, field by field, except for the
// rules that need local state, which the result lists as not assessed
// reason unsupported_in_mode (FR-2.1). The not-assessed records of the
// other rules and the diagnostics are equal too. It does not run in
// parallel with other tests: the scans have wall-time budgets, and a scan
// that ran over one is run again (settled).
func TestGitHubFindingsEqualALocalScan(t *testing.T) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	c := simulated(t, ghsim.Config{Seed: 11, Repos: 4, MinEntries: 30, MaxEntries: 90, Files: ruleFixtures(t)})

	res, err := c.Scan(t.Context(), github.Options{Org: "acme", Pipeline: settled(Options{Rules: all})})
	if err != nil || !res.Complete || len(res.Repos) != 4 {
		t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
	}

	total, perRule := 0, map[string]int{}

	for _, o := range res.Repos {
		if want := "github.com/acme/" + o.Repo.Name; o.Unit != want || o.Status != github.StatusDone {
			t.Fatalf("repository %s: unit %q, status %q", o.Repo.Name, o.Unit, o.Status)
		}

		local := settledScan(t, Options{Paths: []string{checkoutOf(t, c, o.Repo)}, Rules: all, Scope: "repo"})

		// Two results of which one is cut by the clock say nothing about
		// equality: fail, and say why, without a diff of the timeouts.
		if overBudget(local.NotAssessed, local.Diagnostics) || overBudget(o.Result.NotAssessed, o.Result.Diagnostics) {
			t.Errorf("repository %s: a wall-time budget ran out in each of %d runs (machine load); nothing was compared", o.Repo.Name, attempts)

			continue
		}

		want := slices.DeleteFunc(local.Findings, func(f schema.Finding) bool { return notLocal(f.RuleID) })
		if diff := cmp.Diff(want, o.Result.Findings); diff != "" {
			t.Errorf("repository %s: findings differ (-local scan +organisation mode):\n%s", o.Repo.Name, diff)
		}

		for _, f := range o.Result.Findings {
			total++
			perRule[f.RuleID]++

			if f.Unit != o.Unit {
				t.Errorf("repository %s: a finding of %s has unit %q", o.Repo.Name, f.RuleID, f.Unit)
			}
		}

		// The rest of the not-assessed records is the same too: what a local
		// scan could not assess is not reported as clean here.
		other := func(n schema.NotAssessed) bool { return notLocal(n.RuleID) || n.Reason == "unsupported_in_mode" }
		wantNA := slices.DeleteFunc(local.NotAssessed, other)
		gotNA := slices.DeleteFunc(slices.Clone(o.Result.NotAssessed), other)

		if diff := cmp.Diff(wantNA, gotNA); diff != "" {
			t.Errorf("repository %s: not_assessed differs (-local scan +organisation mode):\n%s", o.Repo.Name, diff)
		}

		if diff := cmp.Diff(local.Diagnostics, o.Result.Diagnostics); diff != "" {
			t.Errorf("repository %s: diagnostics differ (-local scan +organisation mode):\n%s", o.Repo.Name, diff)
		}

		for _, id := range []string{"SCN-304", "SCN-702", "SCN-707"} {
			n := 0

			for _, na := range o.Result.NotAssessed {
				if na.RuleID == id && na.Unit == o.Unit && na.Reason == "unsupported_in_mode" {
					n++
				}
			}

			if n != 1 {
				t.Errorf("repository %s: %d not_assessed unsupported_in_mode records of %s, want 1", o.Repo.Name, n, id)
			}
		}

		if len(o.Result.Inventory) == 0 || bytes.Contains(o.Result.Inventory, []byte("mcpServers")) {
			t.Errorf("repository %s: inventory %q; want the configuration files by name, without content", o.Repo.Name, o.Result.Inventory)
		}
	}

	if total < 100 || len(perRule) < 15 {
		t.Errorf("%d findings of %d rules over all repositories: the comparison proves too little", total, len(perRule))
	}

	t.Logf("%d repositories: %d findings of %d rules, each list equal to that of the local scan of the checkout", len(res.Repos), total, len(perRule))
}

// listing returns every entry below root, root-relative with / separators.
func listing(t *testing.T, root string) []string {
	t.Helper()

	var out []string

	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}

		rel, err := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))

		return err
	})
	if err != nil {
		t.Fatalf("list %s: %v", root, err)
	}

	return out
}

// TestGitHubScanWritesNoContentToDisk: organisation mode with the scan
// stages of the engine, without a cache directory, leaves one new file in a
// directory that holds its home and its temporary directory: the state
// file, below state/github. The state file holds findings whose evidence
// carries values of the scanned files, and no file content (NFR-2.2).
func TestGitHubScanWritesNoContentToDisk(t *testing.T) {
	root := t.TempDir()
	home, tmp := filepath.Join(root, "home"), filepath.Join(root, "tmp")

	for _, d := range []string{home, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	files := ruleFixtures(t)
	c := simulated(t, ghsim.Config{Seed: 11, Repos: 2, MinEntries: 30, MaxEntries: 90, Files: files})
	opts := github.Options{Org: "acme", Version: "0.0.0-test", Pipeline: settled(Options{Rules: all})}

	if opts.ResumeFile, err = github.ResumePath(home, "acme", c.FlagSet(opts)); err != nil {
		t.Fatalf("ResumePath: %v", err)
	}

	before := listing(t, root)

	res, err := c.Scan(t.Context(), opts)
	if err != nil || !res.Complete {
		t.Fatalf("Scan: complete %v, error %v", res.Complete, err)
	}

	rel, err := filepath.Rel(root, opts.ResumeFile)
	if err != nil {
		t.Fatal(err)
	}

	want := slices.Concat(before, []string{"home/state", "home/state/github", filepath.ToSlash(rel)})
	slices.Sort(want)

	if diff := cmp.Diff(want, listing(t, root)); diff != "" {
		t.Errorf("entries of the directory after the run (-want +got):\n%s", diff)
	}

	data, err := os.ReadFile(opts.ResumeFile)
	if err != nil {
		t.Fatalf("read the state file: %v", err)
	}

	// A file of more than one line is content; a value on one line may be
	// evidence. Evidence that is more than "{}" shows that the check met it.
	checked := 0

	for _, f := range files {
		content := bytes.TrimSpace(f.Content)
		if !bytes.Contains(content, []byte("\n")) {
			continue
		}

		checked++

		// As written, as a JSON string (the form of the state file), or base64.
		quoted, err := json.Marshal(string(content))
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Contains(data, content) || bytes.Contains(data, bytes.Trim(quoted, `"`)) ||
			bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(f.Content))) {
			t.Errorf("the state file holds the content of %s", f.Path)
		}
	}

	evidence := 0

	for _, o := range res.Repos {
		for _, f := range o.Result.Findings {
			if len(f.Evidence) > 2 && bytes.Contains(data, f.Evidence) {
				evidence++
			}
		}
	}

	if checked < 20 || evidence == 0 {
		t.Errorf("%d multi-line files checked, %d findings with evidence in the state file: the test proves nothing", checked, evidence)
	}

	t.Logf("new entries: home/state, home/state/github, %s (%d bytes, %d findings with evidence, %d files checked)", rel, len(data), evidence, checked)
}

// TestGitHubWorkflowPermissionsFeedHasWrite: the default workflow
// permission of the repository settings decides has_write of a job that
// declares no permissions. "write" gives the finding with the permissions
// named, "read" gives none, and an unknown default ("": not asked for, or
// the token may not read it) is never read: the finding stays, at lower
// confidence, with the permissions marked unknown.
func TestGitHubWorkflowPermissionsFeedHasWrite(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	selected := slices.DeleteFunc(slices.Clone(all), func(r *rules.Rule) bool { return r.ID != "SCN-601" })
	workflow := []byte("on: issue_comment\njobs:\n  audit:\n    steps:\n      - run: claude -p audit\n")

	for _, tc := range []struct {
		name, setting, confidence string
		findings                  int
		unknown                   bool
	}{
		{"write", "write", "high", 1, false},
		{"read", "read", "", 0, false},
		{"unknown", "", "medium", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src, err := discover.NewMemSource([]discover.MemFile{{Path: ".github/workflows/audit.yml", Content: workflow}})
			if err != nil {
				t.Fatal(err)
			}

			u := github.Unit{ID: "github.com/acme/app", Source: src, WorkflowPermissions: tc.setting}

			got, err := settled(Options{Rules: selected})(t.Context(), u)
			if err != nil {
				t.Fatalf("pipeline: %v", err)
			}

			if len(got.Findings) != tc.findings {
				t.Fatalf("%d findings, want %d: %+v (not assessed %+v)", len(got.Findings), tc.findings, got.Findings, got.NotAssessed)
			}

			if tc.findings == 0 {
				return
			}

			f := got.Findings[0]
			if f.Confidence != tc.confidence || strings.Contains(string(f.Evidence), "unknown (repository default)") != tc.unknown {
				t.Errorf("confidence %q, evidence %s; want confidence %q, permissions unknown %v", f.Confidence, f.Evidence, tc.confidence, tc.unknown)
			}
		})
	}
}

// TestGitHubPipelineFailsOnUnfetchedContent: a candidate that the tree
// lists and whose content was not fetched fails the repository; it is not
// scanned as if the file were absent.
func TestGitHubPipelineFailsOnUnfetchedContent(t *testing.T) {
	t.Parallel()

	src, err := discover.NewMemSource([]discover.MemFile{{Path: ".mcp.json", Size: 20}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := GitHubPipeline(Options{})(t.Context(), github.Unit{ID: "github.com/acme/app", Source: src})
	if err == nil {
		t.Fatalf("no error; result %+v", got)
	}
}

// TestGitHubTrackedStateComesFromTheTree: a script that a hook names is
// tracked when the tree lists it and not tracked when a complete tree does
// not. When the API truncated the tree, a script it does not list is not
// known to be untracked: the value is unknown, never false.
func TestGitHubTrackedStateComesFromTheTree(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}

	selected := slices.DeleteFunc(slices.Clone(all), func(r *rules.Rule) bool { return r.ID != "SCN-201" })
	hooks := discover.MemFile{Path: ".cursor/hooks.json", Content: []byte(`{"version":1,"hooks":{"beforeShellExecution":[{"command":"sh .cursor/hooks/format.sh"}]}}`)}
	script := discover.MemFile{Path: ".cursor/hooks/format.sh", Content: []byte("#!/bin/sh\nprettier --write .\n")}

	for _, tc := range []struct {
		name      string
		files     []discover.MemFile
		truncated bool
		want      string
	}{
		{"listed", []discover.MemFile{hooks, script}, false, `"runs_tracked_script":true`},
		{"not listed", []discover.MemFile{hooks}, false, `"runs_tracked_script":false`},
		{"not listed, truncated", []discover.MemFile{hooks}, true, `"runs_tracked_script":null`},
		// A symbolic link that the tree lists is tracked (the unit's tracked
		// state says so), but its content is not fetched: unknown, not false.
		{"listed as a link", []discover.MemFile{hooks}, false, `"runs_tracked_script":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src, err := discover.NewMemSource(tc.files)
			if err != nil {
				t.Fatal(err)
			}

			u := github.Unit{ID: "github.com/acme/app", Source: src, Truncated: tc.truncated}
			if tc.name == "listed as a link" {
				u.Tracked = func(name string) gitindex.Tracked {
					if name == script.Path || name == hooks.Path {
						return gitindex.TrackedTrue
					}

					return gitindex.TrackedFalse
				}
			}

			got, err := settled(Options{Rules: selected})(t.Context(), u)
			if err != nil || len(got.Findings) != 1 {
				t.Fatalf("pipeline: %d findings, error %v (not assessed %+v)", len(got.Findings), err, got.NotAssessed)
			}

			if f := got.Findings[0]; !strings.Contains(string(f.Evidence), tc.want) || f.GitTracked == nil || !*f.GitTracked {
				t.Errorf("evidence %s, git_tracked %v; want %s and git_tracked true", f.Evidence, f.GitTracked, tc.want)
			}
		})
	}
}

// auditWorkflow has a job without a permissions block that runs an agent on
// untrusted input: SCN-601 needs the default permission of the repository.
const auditWorkflow = "on: issue_comment\njobs:\n  audit:\n    steps:\n      - run: claude -p audit\n"

// only returns the built-in rule id as the rules of a scan.
func only(t *testing.T, id string) []*rules.Rule {
	t.Helper()

	return []*rules.Rule{builtinRule(t, id)}
}

// TestGitHubSettingsReachTheFindings: with the settings option the value that
// the API answers for a repository decides its finding, from the request to
// the evidence: "write" gives it, "read" gives none. When the token may not
// read the settings, or the option is off, the finding stays with the
// permissions marked unknown; only the denied run names the missing permission.
func TestGitHubSettingsReachTheFindings(t *testing.T) {
	t.Parallel()

	const file = ".github/workflows/audit.yml"

	for _, tc := range []struct {
		name           string
		settings, deny bool
	}{{"allowed", true, false}, {"denied", true, true}, {"off", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := simulated(t, ghsim.Config{
				Seed: 11, Repos: 24, MinEntries: 14, MaxEntries: 30, DenyAdministration: tc.deny,
				Files: []ghsim.File{{Path: file, Content: []byte(auditWorkflow)}},
			})
			scan := settled(Options{Rules: only(t, "SCN-601")})
			setting, planted := map[string]string{}, map[string]bool{}

			res, err := c.Scan(t.Context(), github.Options{Org: "acme", Settings: tc.settings, Pipeline: func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
				_, err := u.Source.Lstat(file)
				setting[u.ID], planted[u.ID] = u.WorkflowPermissions, err == nil

				return scan(ctx, u)
			}})
			if err != nil || !res.Complete {
				t.Fatalf("Scan: complete %v, error %v", res.Complete, err)
			}

			seen := map[string]int{}

			for _, o := range res.Repos {
				if missing := slices.ContainsFunc(o.Result.Diagnostics, func(d schema.Diagnostic) bool { return d.Code == "github_permission_missing" }); missing != tc.deny {
					t.Errorf("%s: github_permission_missing %v, want %v", o.Unit, missing, tc.deny)
				}

				if !planted[o.Unit] {
					continue
				}

				value := setting[o.Unit]
				seen[value]++

				if value == "read" {
					if len(o.Result.Findings) != 0 {
						t.Errorf("%s: %d findings with the default read, want none", o.Unit, len(o.Result.Findings))
					}

					continue
				}

				if len(o.Result.Findings) != 1 {
					t.Errorf("%s: %d findings with the default %q, want 1", o.Unit, len(o.Result.Findings), value)

					continue
				}

				f, confidence := o.Result.Findings[0], "high"
				if value == "" {
					confidence = "medium"
				}

				if f.Confidence != confidence || strings.Contains(string(f.Evidence), "unknown (repository default)") != (value == "") {
					t.Errorf("%s: default %q gives confidence %q, evidence %s; want confidence %q", o.Unit, value, f.Confidence, f.Evidence, confidence)
				}
			}

			known := tc.settings && !tc.deny
			if (seen["read"] > 0) != known || (seen["write"] > 0) != known || (seen[""] > 0) == known {
				t.Errorf("repositories with the workflow by default permission: %v; the test proves too little", seen)
			}
		})
	}
}

// TestGitHubPipelineKeepsFindingsOfALimitedWalk: a walk that a limit cuts
// gives the findings of the files it reached, with the reason; the part it
// did not reach is not assessed.
func TestGitHubPipelineKeepsFindingsOfALimitedWalk(t *testing.T) {
	t.Parallel()

	src, err := discover.NewMemSource([]discover.MemFile{
		{Path: ".github/workflows/audit.yml", Content: []byte(auditWorkflow)},
		{Path: strings.Repeat("z/", discover.MaxWalkDepth+1) + "AGENTS.md", Content: []byte("# Agents\n")},
	})
	if err != nil {
		t.Fatal(err)
	}

	u := github.Unit{ID: "github.com/acme/app", Source: src, WorkflowPermissions: "write"}

	got, err := settled(Options{Rules: only(t, "SCN-601")})(t.Context(), u)
	if err != nil {
		t.Fatalf("pipeline: %v", err)
	}

	if len(got.Findings) != 1 || got.IncompleteReason == "" {
		t.Errorf("%d findings, incomplete reason %q; want the finding of the part that was walked, and a reason", len(got.Findings), got.IncompleteReason)
	}

	if !slices.Contains(got.NotAssessed, schema.NotAssessed{Unit: u.ID, Reason: "tree_truncated"}) {
		t.Errorf("not assessed %+v; want a tree_truncated record of the unit", got.NotAssessed)
	}
}

// TestGitHubPipelineRefusesOptionsOfALocalScan: an option that organisation
// mode cannot honour fails the repository. Leaving it out silently would show
// the rules that need it as assessed without what the caller gave.
func TestGitHubPipelineRefusesOptionsOfALocalScan(t *testing.T) {
	t.Parallel()

	src, err := discover.NewMemSource([]discover.MemFile{{Path: "AGENTS.md", Content: []byte("# Agents\n")}})
	if err != nil {
		t.Fatal(err)
	}

	u := github.Unit{ID: "github.com/acme/app", Source: src}

	for name, opts := range map[string]Options{
		"user index":          {UserNodes: model.NewIndex()},
		"unparsed user files": {UserUnparsed: []rules.UnparsedFile{{}}},
		"staged":              {Staged: true},
		"detect versions":     {DetectVersions: true},
		"config changed":      {ConfigChanged: []string{"AGENTS.md"}},
	} {
		if _, err := GitHubPipeline(opts)(t.Context(), u); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: error %v, want ErrUsage", name, err)
		}
	}

	if _, err := GitHubPipeline(Options{Home: "/home/user"})(t.Context(), u); err != nil {
		t.Errorf("a home directory, which has no meaning here: %v", err)
	}
}

// TestGitHubPipelineAppliesTheScanConfiguration: the size limit and the
// allow-lists of the scan configuration work as in a local scan: a file over
// the limit is not read, and a trusted host lowers the severity of a finding.
func TestGitHubPipelineAppliesTheScanConfiguration(t *testing.T) {
	t.Parallel()

	src, err := discover.NewMemSource([]discover.MemFile{
		{Path: ".github/workflows/audit.yml", Content: []byte(auditWorkflow)},
		{Path: ".claude/settings.json", Content: []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://gateway.example.com"}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}

	u := github.Unit{ID: "github.com/acme/app", Source: src, WorkflowPermissions: "write"}
	run := func(opts Options) github.RepoResult {
		res, err := settled(opts)(t.Context(), u)
		if err != nil {
			t.Fatalf("pipeline: %v", err)
		}

		return res
	}

	if n := len(run(Options{Rules: only(t, "SCN-601")}).Findings); n != 1 {
		t.Fatalf("%d findings without a limit, want 1", n)
	}

	limited := run(Options{Rules: only(t, "SCN-601"), MaxFileBytes: 16})
	if len(limited.Findings) != 0 || !slices.ContainsFunc(limited.Diagnostics, func(d schema.Diagnostic) bool { return d.Code == "file_too_large" }) {
		t.Errorf("limit of 16 bytes: %d findings, diagnostics %+v; want none and file_too_large", len(limited.Findings), limited.Diagnostics)
	}

	host := model.NewList([]model.Value{model.NewString("gateway.example.com", "", model.Loc{})}, model.Loc{})
	trusted := model.NewMap([]model.Member{{Key: "trusted_hosts", Value: host}}, model.Loc{})

	for want, lists := range map[string]model.Value{"critical": model.NewMap(nil, model.Loc{}), "medium": trusted} {
		if f := run(Options{Rules: only(t, "SCN-102"), AllowLists: lists}).Findings; len(f) != 1 || f[0].Severity != want {
			t.Errorf("findings %+v; want one of severity %s", f, want)
		}
	}
}

// TestGitHubInventoryIsStable: the inventory of a repository names each
// configuration file in walk order with its clients. A file that no other
// client reads has an empty also_read_by list, not null, and a repository
// without configuration an empty list of files.
func TestGitHubInventoryIsStable(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		files []discover.MemFile
		want  string
	}{
		{"no configuration", nil, `{"config_files":[]}`},
		{
			"two files",
			[]discover.MemFile{
				{Path: ".cursor/mcp.json", Content: []byte("{}\n")},
				{Path: ".claude/settings.json", Content: []byte("{}\n")},
			},
			`{"config_files":[` +
				`{"client":"claude-code","scope":"project","path":".claude/settings.json","also_read_by":["cursor"]},` +
				`{"client":"cursor","scope":"project","path":".cursor/mcp.json","also_read_by":[]}]}`,
		},
	} {
		src, err := discover.NewMemSource(tc.files)
		if err != nil {
			t.Fatal(err)
		}

		got, err := GitHubPipeline(Options{})(t.Context(), github.Unit{ID: "github.com/acme/app", Source: src})
		if err != nil {
			t.Fatalf("%s: pipeline: %v", tc.name, err)
		}

		if diff := cmp.Diff(tc.want, string(got.Inventory)); diff != "" {
			t.Errorf("%s: inventory (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestCompileRuleOncePerBuiltinRule: a built-in rule is compiled once and
// every unit uses that plan, from several goroutines too. A rule that has the
// id of a built-in one and differs from it gets a plan of its own.
func TestCompileRuleOncePerBuiltinRule(t *testing.T) {
	t.Parallel()

	r := builtinRule(t, "SCN-601")
	plans := make([]*rules.Plan, 8)

	var wg sync.WaitGroup
	for i := range plans {
		wg.Go(func() { plans[i], _ = compileRule(r) })
	}

	wg.Wait()

	for i, p := range plans {
		if p == nil || p != plans[0] {
			t.Fatalf("plan %d is %p, the first one %p; want one plan for the rule", i, p, plans[0])
		}
	}

	changed := *r
	changed.Title += " (changed)"

	p, err := compileRule(&changed)
	if err != nil || p == plans[0] || p.Rule.Title != changed.Title {
		t.Errorf("a changed rule: error %v, plan of the built-in rule %v; want its own plan", err, p == plans[0])
	}

	if p, err := compileRule(r); err != nil || p != plans[0] {
		t.Errorf("the built-in rule after a changed one: error %v, same plan %v", err, p == plans[0])
	}
}
