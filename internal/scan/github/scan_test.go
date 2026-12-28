// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/pkg/schema"
)

// contentMarker is a string of a planted file; the tests search for it in
// what the scan writes to disk.
const contentMarker = "content-marker-5c1e-of-a-scanned-file"

// version is the scanner version of the runs that keep a state file.
const version = "0.0.0-test"

// catalogue are small files at catalogue paths, for the runs over many
// repositories; one holds the content marker.
func catalogue() []ghsim.File {
	return []ghsim.File{
		{Path: ".mcp.json", Content: []byte(`{"mcpServers":{"docs":{"command":"` + contentMarker + `"}}}` + "\n")},
		{Path: ".claude/settings.json", Content: []byte(`{"permissions":{}}` + "\n")},
		{Path: ".github/workflows/ci.yml", Content: []byte("on: push\njobs: {}\n")},
		{Path: ".cursor/rules/base.mdc", Content: []byte("Always answer briefly.\n")},
		{Path: "AGENTS.md", Content: []byte("# Agents\n")},
		{Path: "docs/guide/AGENTS.md", Content: []byte("# Nested agents\n")},
	}
}

// seen is one repository as the pipeline received it, and its walk.
type seen struct {
	unit github.Unit
	walk discover.WalkResult
}

// pipe stands for the scan stages behind the organisation mode. It walks the
// unit's in-memory tree with the repository rows of the discovery table, as
// a scan does, and reports one finding per candidate that was read; extra
// are findings it adds to every repository.
type pipe struct {
	w     *discover.Walker
	fail  map[string]error // by unit id
	extra []schema.Finding

	mu   sync.Mutex
	seen []seen
}

func newPipe(t *testing.T) *pipe {
	t.Helper()

	w, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(discover.Table()), Tracked: discover.AllTracked})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}

	return &pipe{w: w}
}

func (p *pipe) run(ctx context.Context, u github.Unit) (github.RepoResult, error) {
	if err := p.fail[u.ID]; err != nil {
		return github.RepoResult{}, err
	}

	wr, err := p.w.WalkSource(ctx, u.Source)
	if err != nil {
		return github.RepoResult{}, err
	}

	p.mu.Lock()
	p.seen = append(p.seen, seen{u, wr})
	p.mu.Unlock()

	res := github.RepoResult{Findings: slices.Clone(p.extra)}

	for _, f := range wr.Files {
		if f.Content != nil {
			res.Findings = append(res.Findings, schema.Finding{RuleID: "TEST-001", Unit: u.ID, Location: schema.Location{Path: f.Path}, Evidence: json.RawMessage("{}")})
		}
	}

	return res, nil
}

func (p *pipe) units() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	out := make([]string, len(p.seen))
	for i, s := range p.seen {
		out[i] = s.unit.ID
	}

	return out
}

// lines is a progress writer: it keeps every line and calls after with the
// number of lines written so far.
type lines struct {
	mu    sync.Mutex
	got   []string
	after func(n int)
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	l.got = append(l.got, string(b))
	n := len(l.got)
	l.mu.Unlock()

	if l.after != nil {
		l.after(n)
	}

	return len(b), nil
}

// fetched attributes the requests of a log to repositories. Requests are
// sent one after the other, so a blob batch belongs to the repository whose
// tree was asked for last. It returns, per repository name, the kinds of
// request: "tree", "blobs" (a GraphQL batch or a raw file) and "settings". A
// commit lookup serves up to 100 repositories and belongs to none of them.
func fetched(log []ghsim.Entry) map[string][]string {
	out := map[string][]string{}
	current := ""

	for _, e := range log {
		parts := strings.Split(strings.Trim(e.Path, "/"), "/")

		switch {
		case e.Commits > 0:
		case e.Path == "/graphql" || e.Path == "/api/graphql":
			out[current] = append(out[current], "blobs")
		case len(parts) >= 4 && parts[0] == "repos":
			current = parts[2]
			kind := map[string]string{"git": "tree", "contents": "blobs", "actions": "settings"}[parts[3]]
			out[current] = append(out[current], kind)
		}
	}

	return out
}

// TestScanResumesAfterInterruption: a run over 300 repositories is
// interrupted after repository 120. The rerun with the same flags fetches
// content for repositories 121 to 300 only: for the first 120 the request
// log holds no request at all, because the commit lookup of up to 100
// repositories at once tells the commit to compare; their results come from
// the state file. A third run sends the listing and the lookups only (FR-2.1,
// NFR-2.1).
func TestScanResumesAfterInterruption(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) {
		c.Repos, c.ArchivedPercent, c.ForkPercent, c.TruncatedPercent, c.MaxEntries = 300, 0, 0, 0, 20
		c.Files = catalogue()
	}, nil)
	state := filepath.Join(t.TempDir(), "state", "acme.json")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	first := newPipe(t)
	progress := &lines{after: func(n int) {
		if n == 120 {
			cancel() // the interruption: the same as a signal to the process
		}
	}}

	opts := github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: first.run, Progress: progress}

	part, err := e.client(t, nil).Scan(ctx, opts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted run: got error %v, want context.Canceled", err)
	}

	if len(first.units()) != 120 || len(part.Repos) != 120 || part.Complete {
		t.Fatalf("interrupted run: %d repositories scanned, %d returned, complete %v; want 120, 120, false",
			len(first.units()), len(part.Repos), part.Complete)
	}

	mark := len(e.sim.Log())
	second := newPipe(t)
	opts.Pipeline, opts.Progress = second.run, nil

	res, err := e.client(t, nil).Scan(t.Context(), opts)
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}

	if len(res.Repos) != 300 || !res.Complete {
		t.Fatalf("rerun: %d repositories, complete %v; want 300, true", len(res.Repos), res.Complete)
	}

	reqs := fetched(e.sim.Log()[mark:])

	var wantUnits []string

	for i, r := range res.Repos {
		got := reqs[r.Repo.Name]

		switch {
		case r.Status != github.StatusDone:
			t.Errorf("repository %d %s has status %q, want done", i+1, r.Repo.Name, r.Status)
		case i < 120:
			if !r.Resumed || len(got) != 0 {
				t.Errorf("repository %d %s: resumed %v, requests %v; want resumed without a request", i+1, r.Repo.Name, r.Resumed, got)
			}

			if diff := cmp.Diff(part.Repos[i].Result, r.Result); diff != "" {
				t.Errorf("repository %d %s: the resumed result differs from the first run (-first +rerun):\n%s", i+1, r.Repo.Name, diff)
			}
		default:
			wantUnits = append(wantUnits, r.Unit)

			want := []string{"tree"}
			if len(r.Result.Findings) > 0 {
				want = append(want, "blobs")
			}

			if r.Resumed || !slices.Equal(got, want) {
				t.Errorf("repository %d %s: resumed %v, requests %v; want fetched with %v", i+1, r.Repo.Name, r.Resumed, got, want)
			}
		}
	}

	if diff := cmp.Diff(wantUnits, second.units()); diff != "" {
		t.Errorf("repositories scanned by the rerun (-repositories 121 to 300 +scanned):\n%s", diff)
	}

	blobs := 0

	for _, kinds := range reqs {
		blobs += len(kinds) - 1
	}

	if blobs == 0 {
		t.Error("the rerun fetched no blob at all; the test proves nothing")
	}

	t.Logf("rerun: %d requests; blob requests for %d repositories, all among repositories 121 to 300",
		len(e.sim.Log())-mark, blobs)

	mark = len(e.sim.Log())
	third := newPipe(t)
	opts.Pipeline = third.run

	again, err := e.client(t, nil).Scan(t.Context(), opts)
	if err != nil {
		t.Fatalf("third run: %v", err)
	}

	// Three pages of the listing and three lookups for 300 repositories.
	if log := e.sim.Log()[mark:]; len(fetched(log)) != 0 || len(log) != 6 {
		t.Errorf("third run: %d requests, of repositories %v; want 6 and none", len(log), fetched(log))
	}

	if len(third.units()) != 0 {
		t.Errorf("third run scanned %d repositories, want none", len(third.units()))
	}

	if diff := cmp.Diff(results(res), results(again)); diff != "" {
		t.Errorf("third run: results differ from the rerun (-rerun +third):\n%s", diff)
	}
}

// results are the per-repository results of a run by unit id.
func results(r github.Result) map[string]github.RepoResult {
	out := map[string]github.RepoResult{}
	for _, o := range r.Repos {
		out[o.Unit] = o.Result
	}

	return out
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

// TestScanWritesNothingButTheStateFile: without a cache directory a run
// leaves one new file in a directory that holds its home and its temporary
// directory: the state file, mode 0600, below state/github. The state file
// holds findings and no file content, although the content reached the
// pipeline (NFR-2.2).
func TestScanWritesNothingButTheStateFile(t *testing.T) {
	root := t.TempDir()
	home, tmp := filepath.Join(root, "home"), filepath.Join(root, "tmp")

	for _, d := range []string{home, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)

	e := setup(t, func(c *ghsim.Config) { c.Repos, c.Files = 12, append(catalogue(), planted()...) }, nil)
	p := newPipe(t)
	opts := github.Options{Org: "acme", Version: version, Pipeline: p.run}
	c := e.client(t, nil)

	file, err := github.ResumePath(home, "acme", c.FlagSet(opts))
	if err != nil {
		t.Fatalf("ResumePath: %v", err)
	}

	opts.ResumeFile = file
	before := listing(t, root)

	res, err := c.Scan(t.Context(), opts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	rel, err := filepath.Rel(root, file)
	if err != nil {
		t.Fatal(err)
	}

	want := slices.Concat(before, []string{"home/state", "home/state/github", filepath.ToSlash(rel)})
	slices.Sort(want)

	if diff := cmp.Diff(want, listing(t, root)); diff != "" {
		t.Errorf("entries of the directory after the run (-want +got):\n%s", diff)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read the state file: %v", err)
	}

	fi, err := os.Stat(file)
	if err != nil {
		t.Fatalf("state file: %v", err)
	}

	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("state file has mode %o, want 0600", fi.Mode().Perm())
	}

	delivered, findings := 0, 0

	for _, s := range p.seen {
		for _, f := range s.walk.Files {
			if len(f.Content) < 8 {
				continue
			}

			delivered++

			if bytes.Contains(data, f.Content) || bytes.Contains(data, bytes.TrimSpace(f.Content)) ||
				bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(f.Content))) {
				t.Errorf("the state file holds the content of %s of %s", f.Path, s.unit.ID)
			}
		}
	}

	for _, o := range res.Repos {
		findings += len(o.Result.Findings)
	}

	sawMarker := slices.ContainsFunc(p.seen, func(s seen) bool {
		return slices.ContainsFunc(s.walk.Files, func(f discover.File) bool { return bytes.Contains(f.Content, []byte(contentMarker)) })
	})

	switch {
	case delivered == 0 || findings == 0 || !sawMarker:
		t.Errorf("%d files delivered, %d findings, marker delivered %v: the test proves nothing", delivered, findings, sawMarker)
	case bytes.Contains(data, []byte(contentMarker)) || bytes.Contains(data, []byte(marker)):
		t.Error("the state file holds the content marker or the token")
	case !bytes.Contains(data, []byte(`"rule_id":"TEST-001"`)) || !bytes.Contains(data, []byte(`"github-org=acme"`)):
		t.Errorf("the state file holds no finding or no flag set: %.200s", data)
	}

	t.Logf("new entries: home/state, home/state/github, %s (%d bytes, %d findings, %d files delivered in memory)",
		filepath.ToSlash(rel), len(data), findings, delivered)
}

// checkout writes every file of a repository's default branch, fetched
// through the client, into a new directory, as a clone would, and returns
// the directory and the number of files left out because Windows cannot
// name them.
func checkout(t *testing.T, c *github.Client, r github.Repo) (string, int) {
	t.Helper()

	tree, err := c.Tree(t.Context(), r)
	if err != nil {
		t.Fatalf("tree of %s: %v", r.Name, err)
	}

	var paths []string

	skipped := 0

	for _, en := range tree.Entries {
		switch {
		case en.Type != "blob":
		case runtime.GOOS == "windows" && strings.ContainsAny(en.Path, `"<>|?*:`):
			skipped++
		default:
			paths = append(paths, en.Path)
		}
	}

	blobs, err := c.Blobs(t.Context(), r, r.DefaultBranch, paths)
	if err != nil {
		t.Fatalf("blobs of %s: %v", r.Name, err)
	}

	dir := t.TempDir()

	for p, content := range blobs {
		name := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(name, content, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(name, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return dir, skipped
}

// TestScanDeliversWhatALocalWalkReads: for every repository of a simulated
// organisation, the unit the pipeline receives walks to the same result as
// a checkout of the same files: the same candidates with the same rows,
// sizes, modes and content, the same diagnostics, nothing left unfetched.
// The unit id is github.com/<owner>/<repo>, every file is tracked, and the
// rules that organisation mode cannot assess are listed for the unit, and
// findings of those rules are not reported (FR-2.1).
func TestScanDeliversWhatALocalWalkReads(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.TruncatedPercent, c.Files = 0, append(catalogue(), planted()...) }, nil)
	p := newPipe(t)
	p.extra = []schema.Finding{{RuleID: "SCN-304"}, {RuleID: "SCN-707"}, {RuleID: "SCN-702"}}
	c := e.client(t, nil)

	res, err := c.Scan(t.Context(), github.Options{Org: "acme", Pipeline: p.run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if len(res.Repos) < 20 || len(res.Repos) != len(p.seen) || !res.Complete {
		t.Fatalf("%d repositories, %d scanned, complete %v", len(res.Repos), len(p.seen), res.Complete)
	}

	userScope := []schema.NotAssessed{{Unit: "user", Reason: "unsupported_in_mode", Detail: "user-scope locations are not read in organisation mode"}}
	if diff := cmp.Diff(userScope, res.NotAssessed); diff != "" {
		t.Errorf("not_assessed of the run (-want +got):\n%s", diff)
	}

	candidates := 0

	for i, o := range res.Repos {
		s := p.seen[i]
		if want := "github.com/acme/" + o.Repo.Name; o.Unit != want || s.unit.ID != want {
			t.Fatalf("repository %s: unit id %q, pipeline got %q, want %q", o.Repo.Name, o.Unit, s.unit.ID, want)
		}

		root, skipped := checkout(t, c, o.Repo)

		local, err := p.w.WalkWithLinks(t.Context(), discover.Unit{Root: root})
		if err != nil {
			t.Fatalf("walk of the checkout of %s: %v", o.Repo.Name, err)
		}

		var opts []cmp.Option
		if runtime.GOOS == "windows" {
			// A Windows checkout cannot hold the files that checkout left
			// out, which organisation mode still examines, and NTFS keeps no
			// permission bits: every file of the checkout reports 0666.
			local.FilesExamined += skipped
			opts = append(opts, cmpopts.IgnoreFields(discover.Candidate{}, "Mode"))
		}

		if diff := cmp.Diff(local, s.walk, opts...); diff != "" {
			t.Errorf("repository %s: walk results differ (-checkout +organisation mode):\n%s", o.Repo.Name, diff)
		}

		candidates += len(local.Files)

		want := []schema.NotAssessed{
			{RuleID: "SCN-304", Unit: o.Unit, Reason: "unsupported_in_mode"},
			copilotRecord(o.Unit),
			{RuleID: "SCN-702", Unit: o.Unit, Reason: "unsupported_in_mode", Detail: "user-scope part"},
			{RuleID: "SCN-707", Unit: o.Unit, Reason: "unsupported_in_mode"},
		}
		if diff := cmp.Diff(want, o.Result.NotAssessed); diff != "" {
			t.Errorf("repository %s: not_assessed (-want +got):\n%s", o.Repo.Name, diff)
		}

		rules := map[string]int{}
		for _, f := range o.Result.Findings {
			rules[f.RuleID]++
		}

		if rules["SCN-304"] != 0 || rules["SCN-707"] != 0 || rules["SCN-702"] != 1 {
			t.Errorf("repository %s: findings per rule %v; want none of SCN-304 and SCN-707 and the one of SCN-702", o.Repo.Name, rules)
		}
	}

	if candidates < 40 {
		t.Errorf("%d candidates over all repositories: the comparison proves too little", candidates)
	}

	t.Logf("%d repositories, %d candidates: every walk equals the walk of the checkout", len(res.Repos), candidates)
}

// TestTruncatedTreeIsNotAssessed: when the API truncates a tree, the files
// below the configuration directories are still scanned, and each
// depth-bounded pattern that lies outside them, such as a nested AGENTS.md,
// is recorded as not assessed with reason tree_truncated: its absence is
// never read as "no such file". A complete tree has no such record.
func TestTruncatedTreeIsNotAssessed(t *testing.T) {
	t.Parallel()

	for _, percent := range []int{100, 0} {
		e := setup(t, func(c *ghsim.Config) {
			c.Repos, c.ArchivedPercent, c.ForkPercent, c.TruncatedPercent, c.Files = 8, 0, 0, percent, catalogue()
		}, nil)
		p := newPipe(t)

		res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Pipeline: p.run})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}

		read := map[string]bool{}

		for _, s := range p.seen {
			for _, f := range s.walk.Files {
				read[f.Path] = true
			}
		}

		for _, o := range res.Repos {
			nested := schema.NotAssessed{Unit: o.Unit, Path: "**/AGENTS.md", Reason: "tree_truncated"}
			warned := slices.ContainsFunc(o.Result.Diagnostics, func(d schema.Diagnostic) bool {
				return d.Code == "github_tree_truncated" && d.Class == "warning" && d.Unit == o.Unit
			})

			if got := slices.Contains(o.Result.NotAssessed, nested); got != (percent == 100) || warned != got || o.Status != github.StatusDone {
				t.Errorf("truncated %d%%, %s: tree_truncated for nested AGENTS.md %v, diagnostic %v, status %s",
					percent, o.Repo.Name, got, warned, o.Status)
			}

			for _, na := range o.Result.NotAssessed {
				if na.Reason == "tree_truncated" && (strings.HasPrefix(na.Path, ".claude/") || strings.HasPrefix(na.Path, ".github/") || strings.HasPrefix(na.Path, ".cursor/")) {
					t.Errorf("%s: %s lies below a directory that was fetched whole; it was assessed", o.Repo.Name, na.Path)
				}
			}
		}

		if !read[".claude/settings.json"] || !read[".github/workflows/ci.yml"] || !read["AGENTS.md"] || read["docs/guide/AGENTS.md"] != (percent == 0) {
			t.Errorf("truncated %d%%: files read %v", percent, read)
		}
	}
}

// TestScanSettings: with the settings option the default workflow
// permission of each repository reaches the pipeline. When the token lacks
// the permission, the 403 is not waited out as a rate limit: the value
// stays unknown and the repository carries github_permission_missing.
// Without the option the endpoint is not called.
func TestScanSettings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		settings, deny bool
	}{{"allowed", true, false}, {"denied", true, true}, {"off", false, false}} {
		e := setup(t, func(c *ghsim.Config) { c.Repos, c.DenyAdministration, c.Files = 10, tc.deny, catalogue() }, nil)
		p := newPipe(t)

		res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Settings: tc.settings, Pipeline: p.run})
		if err != nil {
			t.Fatalf("%s: Scan: %v", tc.name, err)
		}

		reqs := fetched(e.sim.Log())
		values := map[string]int{}

		for i, o := range res.Repos {
			perm := p.seen[i].unit.WorkflowPermissions
			values[perm]++

			missing := slices.ContainsFunc(o.Result.Diagnostics, func(d schema.Diagnostic) bool {
				return d.Code == "github_permission_missing" && d.Class == "warning" && d.Unit == o.Unit
			})

			if asked := slices.Contains(reqs[o.Repo.Name], "settings"); asked != tc.settings || missing != tc.deny ||
				(perm == "") != (tc.deny || !tc.settings) || o.Status != github.StatusDone {
				t.Errorf("%s, %s: settings asked %v, permission %q, github_permission_missing %v, status %s",
					tc.name, o.Repo.Name, asked, perm, missing, o.Status)
			}
		}

		if tc.name == "allowed" && (values["read"] == 0 || values["write"] == 0 || values["read"]+values["write"] != len(res.Repos)) {
			t.Errorf("allowed: permissions %v, want read and write only, both present", values)
		}

		e.mu.Lock()
		slept := slices.Clone(e.sleeps)
		e.mu.Unlock()

		if i := slices.IndexFunc(slept, func(d time.Duration) bool { return d >= time.Minute }); i >= 0 {
			t.Errorf("%s: the run waited %v; a missing permission is no rate limit", tc.name, slept[i])
		}
	}
}

// TestScanProgressAndFailure: progress goes to the given writer, one line
// per repository in the form "[3/10] acme/app ... 4 findings", and nothing
// is printed when quiet. A repository whose scan fails is recorded as
// failed, makes the run incomplete, has no findings, and is fetched again
// by the next run; its error text is not printed.
func TestScanProgressAndFailure(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.Repos, c.ArchivedPercent, c.ForkPercent, c.Files = 10, 0, 0, catalogue() }, nil)
	state := filepath.Join(t.TempDir(), "state.json")
	names := e.sim.Repos()
	slices.SortFunc(names, func(a, b ghsim.Repo) int { return strings.Compare(a.Name, b.Name) })
	broken := "github.com/acme/" + names[3].Name

	p := newPipe(t)
	p.fail = map[string]error{broken: errors.New("pipeline detail that must not be printed")}
	out := &lines{}

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: p.run, Progress: out})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if res.Complete || len(res.Repos) != 10 {
		t.Fatalf("complete %v with %d repositories; want an incomplete run of 10", res.Complete, len(res.Repos))
	}

	var want []string

	for i, o := range res.Repos {
		line := fmt.Sprintf("[%d/10] acme/%s ... %d findings\n", i+1, o.Repo.Name, len(o.Result.Findings))

		if o.Unit == broken {
			line = fmt.Sprintf("[%d/10] acme/%s ... failed\n", i+1, o.Repo.Name)

			if o.Status != github.StatusFailed || len(o.Result.Findings) != 0 {
				t.Errorf("the broken repository has status %q and %d findings", o.Status, len(o.Result.Findings))
			}
		} else if o.Status != github.StatusDone {
			t.Errorf("%s has status %q, want done", o.Repo.Name, o.Status)
		}

		want = append(want, line)
	}

	if diff := cmp.Diff(want, out.got); diff != "" {
		t.Errorf("progress lines (-want +got):\n%s", diff)
	}

	if !regexp.MustCompile(`^\[1/10\] acme/\S+ \.\.\. \d+ findings\n$`).MatchString(out.got[0]) {
		t.Errorf("first progress line %q", out.got[0])
	}

	// The rerun scans the failed repository again and nothing else; quiet
	// prints nothing.
	again, quiet := newPipe(t), &lines{}

	res, err = e.client(t, nil).Scan(t.Context(), github.Options{
		Org: "acme", ResumeFile: state, Version: version, Pipeline: again.run, Progress: quiet, Quiet: true,
	})
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}

	if diff := cmp.Diff([]string{broken}, again.units()); diff != "" || !res.Complete || len(quiet.got) != 0 {
		t.Errorf("rerun: scanned (-want +got) %s, complete %v, %d progress lines with quiet", diff, res.Complete, len(quiet.got))
	}

	// Another flag set does not use the state of this one.
	other := newPipe(t)

	if _, err = e.client(t, nil).Scan(t.Context(), github.Options{
		Org: "acme", ResumeFile: state, Version: version, Pipeline: other.run, Filter: github.Filter{MaxRepos: 4},
	}); err != nil || len(other.units()) != 4 {
		t.Errorf("another flag set: %d repositories scanned (%v), want all 4", len(other.units()), err)
	}

	if _, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme"}); err == nil {
		t.Error("a run without a pipeline returned no error")
	}

	// A state file without the scanner version could hand the results of
	// another version's rules to this one: refused before any request.
	mark := len(e.sim.Log())

	if _, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Pipeline: p.run}); !errors.Is(err, github.ErrVersion) {
		t.Errorf("a state file without a version: error %v, want ErrVersion", err)
	}

	if n := len(e.sim.Log()) - mark; n != 0 {
		t.Errorf("a refused run sent %d requests", n)
	}
}

// TestScanUnitIDOfAnEnterpriseHost: on a GitHub Enterprise Server the unit
// id starts with its host, lower-cased and without a port.
func TestScanUnitIDOfAnEnterpriseHost(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.Repos, c.ArchivedPercent, c.ForkPercent, c.Files = 3, 0, 0, catalogue() }, nil)
	p := newPipe(t)

	res, err := e.client(t, func(c *github.Config) { c.APIURL = "https://GHE.example.com:8443/api/v3" }).
		Scan(t.Context(), github.Options{Org: "acme", Pipeline: p.run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	for _, o := range res.Repos {
		if want := "ghe.example.com/acme/" + o.Repo.Name; o.Unit != want {
			t.Errorf("unit id %q, want %q", o.Unit, want)
		}
	}

	if len(res.Repos) != 3 {
		t.Errorf("%d repositories, want 3", len(res.Repos))
	}
}

// TestScanReadsAFollowedFileOnDemand: a file that the tree lists and that
// is no candidate (a script that a configuration file names) is fetched
// into memory when the pipeline reads it by name, once; a name that the
// tree does not list is absent and causes no request; and the state file
// does not hold the content.
func TestScanReadsAFollowedFileOnDemand(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) {
		c.Repos, c.ArchivedPercent, c.ForkPercent, c.TruncatedPercent, c.Files = 3, 0, 0, 0, catalogue()
	}, nil)
	state := filepath.Join(t.TempDir(), "state.json")
	got := map[string][]byte{}

	read := func(_ context.Context, u github.Unit) (github.RepoResult, error) {
		if _, err := u.Source.ReadFile("README.md", 1<<20); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: README.md is a candidate or was fetched ahead: %v", u.ID, err)
		}

		for range 2 {
			data, err := u.ReadFile("README.md", 1<<20)
			if err != nil {
				t.Errorf("%s: read of a listed file: %v", u.ID, err)
			}

			got[u.ID] = data
		}

		if cut, err := u.ReadFile("README.md", 3); err != nil || len(cut) != 4 {
			t.Errorf("%s: read with limit 3: %d bytes, error %v; want 4 bytes", u.ID, len(cut), err)
		}

		if _, err := u.ReadFile("scripts/absent.sh", 1<<20); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: read of a file the tree does not list: %v, want fs.ErrNotExist", u.ID, err)
		}

		return github.RepoResult{}, nil
	}

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: read})
	if err != nil || !res.Complete || len(res.Repos) != 3 {
		t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
	}

	reqs := fetched(e.sim.Log())

	kept, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(kept, []byte("Synthetic repository")) {
		t.Error("the state file holds the content of a followed file")
	}

	for _, o := range res.Repos {
		if want := e.want(o.Repo.Name, "README.md"); len(want) == 0 || !bytes.Equal(got[o.Unit], want) {
			t.Errorf("%s: read %q, want %q", o.Repo.Name, got[o.Unit], want)
		}

		// One tree request, one batch of candidates, one followed file.
		if diff := cmp.Diff([]string{"tree", "blobs", "blobs"}, reqs[o.Repo.Name]); diff != "" {
			t.Errorf("%s: requests (-want +got):\n%s", o.Repo.Name, diff)
		}
	}
}

// TestScanFailsOnContentOfAnotherCommit: when the API answers a blob request
// with the content of another commit, the fetched content is not the blob
// that the tree lists. Such a repository fails: it has no findings, and the
// state file does not record it as done, so the next run scans it again. The
// other repositories are done.
func TestScanFailsOnContentOfAnotherCommit(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex

	moved := 0
	e := setup(t, func(c *ghsim.Config) { c.Files = catalogue() }, func(next http.Handler) http.Handler {
		return rewriting(next, func(r *http.Request, body []byte) []byte {
			if !strings.HasSuffix(r.URL.Path, "graphql") || !bytes.Contains(body, []byte(contentMarker)) {
				return body
			}

			mu.Lock()
			moved++
			mu.Unlock()

			return bytes.ReplaceAll(body, []byte(contentMarker), []byte("content-of-the-next-commit"))
		})
	})
	state := filepath.Join(t.TempDir(), "state.json")
	p := newPipe(t)

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: p.run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	failed, done := 0, 0

	for _, o := range res.Repos {
		switch o.Status {
		case github.StatusFailed:
			failed++

			if len(o.Result.Findings) != 0 {
				t.Errorf("%s failed with %d findings", o.Repo.Name, len(o.Result.Findings))
			}
		case github.StatusDone:
			done++

			if slices.ContainsFunc(o.Result.Findings, func(f schema.Finding) bool { return f.Location.Path == ".mcp.json" }) {
				t.Errorf("%s is done with a finding on content of another commit", o.Repo.Name)
			}
		}
	}

	if moved == 0 || failed != moved || done == 0 || res.Complete {
		t.Errorf("%d answers changed, %d repositories failed, %d done, complete %v; want one failure per changed answer and the rest done",
			moved, failed, done, res.Complete)
	}

	// The rerun fetches content again for the failed repositories only.
	mark := len(e.sim.Log())

	if _, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: newPipe(t).run}); err != nil {
		t.Fatalf("rerun: %v", err)
	}

	refetched := 0

	for _, kinds := range fetched(e.sim.Log()[mark:]) {
		if slices.Contains(kinds, "blobs") {
			refetched++
		}
	}

	if refetched != failed {
		t.Errorf("the rerun fetched content of %d repositories, want the %d that failed", refetched, failed)
	}
}

// eightRepos is an organisation of eight repositories with whole trees, all of
// them scanned.
func eightRepos(c *ghsim.Config) {
	c.Repos, c.ArchivedPercent, c.ForkPercent, c.TruncatedPercent, c.Files = 8, 0, 0, 0, catalogue()
}

// treeOf reports whether r asks for a tree of the repository name.
func treeOf(r *http.Request, name string) bool {
	return strings.HasPrefix(r.URL.Path, "/repos/acme/"+name+"/git/trees/")
}

// answering answers the tree requests of the repository *name with status and
// body until *name is empty; every other request reaches next.
func answering(name *string, status int, body string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if *name == "" || !treeOf(r, *name) {
				next.ServeHTTP(w, r)

				return
			}

			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
}

// outcomeOf returns the outcome of the repository name; every other
// repository of the run must be done.
func outcomeOf(t *testing.T, res github.Result, name string) github.Outcome {
	t.Helper()

	var out github.Outcome

	for _, o := range res.Repos {
		if o.Repo.Name == name {
			out = o
		} else if o.Status != github.StatusDone || len(o.Result.NotAssessed) == 0 {
			t.Errorf("%s: status %q; the other repositories are done", o.Repo.Name, o.Status)
		}
	}

	if out.Unit == "" || len(res.Repos) != 8 {
		t.Fatalf("%d repositories, %s among them %v; want 8 with it", len(res.Repos), name, out.Unit != "")
	}

	return out
}

// TestScanStatusOfARefusedTree: what the API answers instead of a tree
// decides the outcome. The rate limit leaves the repository incomplete and
// any other error failed: neither has findings, each has one diagnostic that
// names the cause without the text of the answer, and the next run scans that
// repository again and no other. A repository without a commit has no tree
// and no file: it is done, and a diagnostic says why nothing was scanned.
func TestScanStatusOfARefusedTree(t *testing.T) {
	t.Parallel()

	const detail = "text of the answer"

	for _, tc := range []struct {
		name          string
		http          int
		body          string
		status        string
		code, class   string
		scannedByScan bool
	}{
		{"rate limit", http.StatusForbidden, `{"message":"` + detail + `"}`, github.StatusIncomplete, "github_rate_limited", "warning", false},
		{"server error", http.StatusInternalServerError, detail, github.StatusFailed, "github_repository_failed", "error", false},
		{"not found", http.StatusNotFound, `{"message":"` + detail + `"}`, github.StatusFailed, "github_repository_failed", "error", false},
		{"no tree in the answer", http.StatusOK, `{"message":"` + detail + `"}`, github.StatusFailed, "github_repository_failed", "error", false},
		{"another conflict", http.StatusConflict, `{"message":"` + detail + `"}`, github.StatusFailed, "github_repository_failed", "error", false},
		{"conflict that does not parse", http.StatusConflict, "Git Repository is empty.", github.StatusFailed, "github_repository_failed", "error", false},
		{"empty repository", http.StatusConflict, `{"message":"Git Repository is empty.","status":"409"}`, github.StatusDone, "github_repository_empty", "info", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var target string

			e := setup(t, eightRepos, answering(&target, tc.http, tc.body))
			name := e.sim.Repos()[3].Name
			target = name
			unit := "github.com/acme/" + name
			state := filepath.Join(t.TempDir(), "state.json")
			first := newPipe(t)

			res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: first.run})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			o := outcomeOf(t, res, name)
			if o.Status != tc.status || o.SHA != "" || len(o.Result.Findings) != 0 || res.Complete != (tc.status == github.StatusDone) {
				t.Errorf("status %q, SHA %q, %d findings, run complete %v; want %q without SHA and findings",
					o.Status, o.SHA, len(o.Result.Findings), res.Complete, tc.status)
			}

			if d := o.Result.Diagnostics; len(d) != 1 || d[0].Code != tc.code || d[0].Class != tc.class || d[0].Unit != unit ||
				d[0].Message == "" || strings.Contains(d[0].Message, detail) {
				t.Errorf("diagnostics %+v; want one %s of class %s for the unit, without the text of the answer", d, tc.code, tc.class)
			}

			if slices.Contains(first.units(), unit) != tc.scannedByScan {
				t.Errorf("the pipeline ran over the repository: %v, want %v", !tc.scannedByScan, tc.scannedByScan)
			}

			target = "" // the API answers with the tree now
			again := newPipe(t)

			res, err = e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: again.run})
			if err != nil || !res.Complete {
				t.Fatalf("rerun: complete %v, error %v", res.Complete, err)
			}

			if diff := cmp.Diff([]string{unit}, again.units()); diff != "" {
				t.Errorf("repositories scanned by the rerun (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanLeavesOutUnusablePaths: a file whose name the in-memory tree cannot
// hold (a backslash, a name that is no UTF-8) does not take the rest of the
// repository with it. The other files are scanned, and one record says how
// many were left out: they are never read as absent. Reading such a file by
// name reports content that was not fetched.
func TestScanLeavesOutUnusablePaths(t *testing.T) {
	t.Parallel()

	const odd = `.claude/skills/a\b/SKILL.md`

	var target string

	e := setup(t, eightRepos, func(next http.Handler) http.Handler {
		return rewriting(next, func(r *http.Request, body []byte) []byte {
			if target == "" || !treeOf(r, target) {
				return body
			}

			// Raw bytes: the second name is not UTF-8, as git allows.
			blob := `","mode":"100644","type":"blob","sha":"0123456789012345678901234567890123456789","size":5}`
			added := `"tree":[{"path":".claude/skills/a\\b/SKILL.md` + blob + `,{"path":"docs/` + "\xff" + blob + `,{"path":"docs/` + "\xfe" + blob + `,`

			return bytes.Replace(body, []byte(`"tree":[`), []byte(added), 1)
		})
	})
	target = e.sim.Repos()[3].Name
	p := newPipe(t)

	run := func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
		if u.ID == "github.com/acme/"+target {
			if _, err := u.ReadFile(odd, 10); !errors.Is(err, github.ErrNotFetched) {
				t.Errorf("read of the left-out file: %v, want ErrNotFetched", err)
			}
		}

		return p.run(ctx, u)
	}

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Pipeline: run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	o := outcomeOf(t, res, target)
	if o.Status != github.StatusDone || !slices.Contains(p.units(), o.Unit) {
		t.Fatalf("status %q, scanned %v; want done", o.Status, p.units())
	}

	want := schema.NotAssessed{Unit: o.Unit, Reason: "input_unparsed", Detail: "files with a name that cannot be used: 3"}

	for _, r := range res.Repos {
		if got := slices.Contains(r.Result.NotAssessed, schema.NotAssessed{Unit: r.Unit, Reason: want.Reason, Detail: want.Detail}); got != (r.Unit == want.Unit) {
			t.Errorf("%s: record of the left-out files %v; not assessed %+v", r.Unit, got, r.Result.NotAssessed)
		}
	}
}

// TestScanRecordsLinksAndSubmodules: a symbolic link or a submodule at a
// place where a scan looks for configuration has no content in the tree. It
// is listed as not assessed by its path, never left out as absent. One at
// another place, or below a directory that the walk skips, has no record.
func TestScanRecordsLinksAndSubmodules(t *testing.T) {
	t.Parallel()

	const (
		link      = "a symbolic link; organisation mode does not read its target"
		submodule = "a submodule; organisation mode does not read its files"
	)

	var target string

	e := setup(t, eightRepos, func(next http.Handler) http.Handler {
		return rewriting(next, func(r *http.Request, body []byte) []byte {
			if target == "" || !treeOf(r, target) {
				return body
			}

			added := `"tree":[`

			for _, en := range []github.Entry{
				{Path: ".codex", Mode: "120000", Type: "blob"},
				{Path: ".vscode", Mode: "160000", Type: "commit"},
				{Path: "CLAUDE.md", Mode: "120000", Type: "blob"},
				{Path: "docs/logo.png", Mode: "120000", Type: "blob"},
				{Path: "libs/dependency", Mode: "160000", Type: "commit"},
				{Path: "node_modules/dep/AGENTS.md", Mode: "120000", Type: "blob"},
				{Path: "services/api/AGENTS.md", Mode: "120000", Type: "blob"},
			} {
				added += `{"path":"` + en.Path + `","mode":"` + en.Mode + `","type":"` + en.Type + `","sha":"0123456789012345678901234567890123456789"},`
			}

			return bytes.Replace(body, []byte(`"tree":[`), []byte(added), 1)
		})
	})
	target = e.sim.Repos()[3].Name

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Pipeline: newPipe(t).run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	o := outcomeOf(t, res, target)
	if o.Status != github.StatusDone {
		t.Fatalf("status %q, diagnostics %+v; want done", o.Status, o.Result.Diagnostics)
	}

	for _, r := range res.Repos {
		var want []schema.NotAssessed
		if r.Unit == o.Unit {
			want = []schema.NotAssessed{
				{Unit: r.Unit, Path: ".codex", Reason: "input_unparsed", Detail: link},
				{Unit: r.Unit, Path: ".vscode", Reason: "input_unparsed", Detail: submodule},
				{Unit: r.Unit, Path: "CLAUDE.md", Reason: "input_unparsed", Detail: link},
				{Unit: r.Unit, Path: "services/api/AGENTS.md", Reason: "input_unparsed", Detail: link},
			}
		}

		got := slices.DeleteFunc(slices.Clone(r.Result.NotAssessed), func(n schema.NotAssessed) bool { return n.Reason != "input_unparsed" })
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("%s: records of links and submodules (-want +got):\n%s", r.Unit, diff)
		}
	}
}

// TestScanKeepsPartialFindings: when the pipeline stops at a limit, the
// repository is incomplete with the findings made before it, and so is the
// run. The state file keeps no result for it: the next run scans it again.
func TestScanKeepsPartialFindings(t *testing.T) {
	t.Parallel()

	e := setup(t, eightRepos, nil)
	name := e.sim.Repos()[3].Name
	unit := "github.com/acme/" + name
	state := filepath.Join(t.TempDir(), "state.json")
	out := &lines{}
	p := newPipe(t)
	p.extra = []schema.Finding{{RuleID: "TEST-002", Evidence: json.RawMessage("{}")}}

	limited := func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
		res, err := p.run(ctx, u)
		if u.ID == unit {
			res.IncompleteReason = "limit"
		}

		return res, err
	}

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: limited, Progress: out})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	o := outcomeOf(t, res, name)
	if o.Status != github.StatusIncomplete || res.Complete || o.Result.IncompleteReason != "limit" ||
		!slices.ContainsFunc(o.Result.Findings, func(f schema.Finding) bool { return f.RuleID == "TEST-002" }) {
		t.Errorf("status %q, run complete %v, reason %q, %d findings; want incomplete with the partial findings",
			o.Status, res.Complete, o.Result.IncompleteReason, len(o.Result.Findings))
	}

	if !slices.ContainsFunc(out.got, func(l string) bool { return strings.HasSuffix(l, "/"+name+" ... incomplete\n") }) {
		t.Errorf("progress %q; want the repository reported as incomplete", out.got)
	}

	again := newPipe(t)

	res, err = e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: again.run})
	if diff := cmp.Diff([]string{unit}, again.units()); err != nil || diff != "" || !res.Complete {
		t.Errorf("rerun: complete %v, error %v, scanned (-want +got):\n%s", res.Complete, err, diff)
	}
}
