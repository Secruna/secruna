// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"bytes"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
)

// commitID finds a commit in the answer to a commit lookup.
var commitID = regexp.MustCompile(`"oid":"[0-9a-f]{40}"`)

// lookup reports whether body is a query for the commits of default branches
// or the answer to one.
func lookup(body []byte) bool { return bytes.Contains(body, []byte("defaultBranchRef")) }

// TestScanPinsEveryRequestToOneCommit: a push to every repository while the
// run is going on changes nothing in it. The commits are looked up first, and
// each tree, blob and raw-file request names that commit and never the
// branch, so the tree and the files belong together. The outcome holds the
// commit.
func TestScanPinsEveryRequestToOneCommit(t *testing.T) {
	t.Parallel()

	var e *env

	// A text over the simulator's GraphQL limit is refetched as a raw file.
	large := ghsim.File{Path: ".cursor/rules/large.mdc", Content: bytes.Repeat([]byte("Answer briefly.\n"), 40<<10)}
	pushed := false
	e = setup(t, func(c *ghsim.Config) { eightRepos(c); c.Files = append(catalogue(), large) }, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/git/trees/") && !pushed {
				pushed = true

				for _, r := range e.sim.Repos() {
					e.sim.Push(r.Name)
				}
			}

			next.ServeHTTP(w, r)
		})
	})

	before := map[string]string{}
	for _, r := range e.sim.Repos() {
		before[r.Name] = r.Commit
	}

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Pipeline: newPipe(t).run})
	if err != nil || !res.Complete || len(res.Repos) != 8 || !pushed {
		t.Fatalf("Scan: %d repositories, complete %v, pushed %v, error %v", len(res.Repos), res.Complete, pushed, err)
	}

	for _, o := range res.Repos {
		if o.SHA != before[o.Repo.Name] || o.SHA == e.commit(o.Repo.Name) {
			t.Errorf("%s: SHA %q, want the commit before the push, %q", o.Repo.Name, o.SHA, before[o.Repo.Name])
		}
	}

	trees, batches, raw := 0, 0, 0

	for _, s := range e.wire.sent() {
		repo, rest, _ := strings.Cut(strings.TrimPrefix(s.Path, "/repos/acme/"), "/")

		switch {
		case strings.HasPrefix(rest, "git/trees/"):
			trees++

			if rest != "git/trees/"+before[repo] {
				t.Errorf("tree request %s does not name the commit", s.Path)
			}
		case strings.HasPrefix(rest, "contents/"):
			raw++

			if s.Query != "ref="+before[repo] {
				t.Errorf("raw-file request %s?%s does not name the commit", s.Path, s.Query)
			}
		case s.Path == "/graphql" && !lookup([]byte(s.Body)):
			batches++

			if m := queried.FindStringSubmatch(s.Body); m == nil || strings.Contains(s.Body, `"main:`) || !strings.Contains(s.Body, before[m[1]]+":") {
				t.Errorf("blob batch does not name the commit: %.200s", s.Body)
			}
		}
	}

	if trees != 8 || batches == 0 || raw == 0 {
		t.Errorf("%d tree requests, %d blob batches, %d raw files; the test needs all three", trees, batches, raw)
	}
}

// TestScanRepeatsOnlyPushedRepositories: the state file records the commit. A
// rerun scans a repository again when its default branch has another commit,
// even one with the same tree, and sends no request of its own for any other.
func TestScanRepeatsOnlyPushedRepositories(t *testing.T) {
	t.Parallel()

	e := setup(t, eightRepos, nil)
	state := filepath.Join(t.TempDir(), "state.json")
	opts := github.Options{Org: "acme", ResumeFile: state, Version: version, Pipeline: newPipe(t).run}

	if _, err := e.client(t, nil).Scan(t.Context(), opts); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	name := e.sim.Repos()[3].Name
	e.sim.Push(name)

	mark, again := len(e.sim.Log()), newPipe(t)
	opts.Pipeline = again.run

	res, err := e.client(t, nil).Scan(t.Context(), opts)
	if err != nil || !res.Complete {
		t.Fatalf("rerun: complete %v, error %v", res.Complete, err)
	}

	if diff := cmp.Diff([]string{"github.com/acme/" + name}, again.units()); diff != "" {
		t.Errorf("repositories scanned by the rerun (-want +got):\n%s", diff)
	}

	for repo, kinds := range fetched(e.sim.Log()[mark:]) {
		if repo != name {
			t.Errorf("the rerun sent requests %v for %s, which has no new commit", kinds, repo)
		}
	}

	for _, o := range res.Repos {
		if o.SHA != e.commit(o.Repo.Name) {
			t.Errorf("%s: SHA %q, want the commit %q", o.Repo.Name, o.SHA, e.commit(o.Repo.Name))
		}
	}
}

// TestScanWithoutAKnownCommit: when the lookup gives no commit that can be
// used, the repositories are scanned at the branch, with the check of each
// file against the tree, and never taken for empty. Such a result is not
// reused: the next run scans the repositories again, also at the same tree.
func TestScanWithoutAKnownCommit(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]string{
		"error instead of data":     `{"data":null,"errors":[{"message":"Something went wrong"}]}`,
		"no JSON":                   `<html>`,
		"no repository":             `{"data":{}}`,
		"no default branch":         `{"data":{"r0":{"nameWithOwner":"acme/example-001","defaultBranchRef":null}}}`,
		"an id that is no commit":   "",
		"another repository's name": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := 0
			e := setup(t, eightRepos, func(next http.Handler) http.Handler {
				return rewriting(next, func(r *http.Request, body []byte) []byte {
					switch {
					case !strings.HasSuffix(r.URL.Path, "graphql") || !lookup(body):
						return body
					case strings.HasPrefix(name, "an id"):
						body = commitID.ReplaceAll(body, []byte(`"oid":"main:../0123456789012345678901234567890123"`))
					case strings.HasPrefix(name, "another"):
						body = bytes.ReplaceAll(body, []byte(`"nameWithOwner":"acme/`), []byte(`"nameWithOwner":"acme/other-`))
					default:
						body = []byte(answer)
					}

					changed++

					return body
				})
			})
			opts := github.Options{Org: "acme", ResumeFile: filepath.Join(t.TempDir(), "state.json"), Version: version}

			for run := range 2 {
				p := newPipe(t)
				opts.Pipeline = p.run

				res, err := e.client(t, nil).Scan(t.Context(), opts)
				if err != nil || !res.Complete || len(res.Repos) != 8 {
					t.Fatalf("run %d: %d repositories, complete %v, error %v", run+1, len(res.Repos), res.Complete, err)
				}

				if len(p.units()) != 8 || changed != run+1 {
					t.Errorf("run %d: %d repositories scanned after %d changed answers; want all 8", run+1, len(p.units()), changed)
				}

				for _, o := range res.Repos {
					if o.SHA != "" || o.Resumed || len(o.Result.Diagnostics) != 0 {
						t.Errorf("run %d, %s: SHA %q, resumed %v, diagnostics %+v; want a scan without a known commit", run+1, o.Repo.Name, o.SHA, o.Resumed, o.Result.Diagnostics)
					}
				}
			}

			for _, s := range e.wire.sent() {
				if strings.Contains(s.Path, "/git/trees/") && !strings.HasSuffix(s.Path, "/main") {
					t.Errorf("tree request %s; want the branch", s.Path)
				}
			}
		})
	}
}

// TestCommitsAsksForAHundredRepositoriesAtOnce: 250 repositories cost three
// lookups. One that the API does not show stays without a commit and does not
// keep the others from theirs; a name that cannot stand in a query is refused
// before any request.
func TestCommitsAsksForAHundredRepositoriesAtOnce(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.Repos, c.ArchivedPercent, c.ForkPercent = 250, 0, 0 }, nil)
	c := e.client(t, nil)

	repos, _, err := c.ListRepos(t.Context(), "acme", github.Filter{})
	if err != nil || len(repos) != 250 {
		t.Fatalf("ListRepos: %d repositories, error %v", len(repos), err)
	}

	repos[120].Name = "gone"
	mark := len(e.sim.Log())

	got, err := c.Commits(t.Context(), repos)
	if err != nil || len(got) != 250 {
		t.Fatalf("Commits: %d repositories, error %v", len(got), err)
	}

	if n := len(e.sim.Log()) - mark; n != 3 {
		t.Errorf("%d requests, want 3", n)
	}

	for i, r := range got {
		want := repos[i]
		if want.Commit = ""; i != 120 {
			want.Commit = e.commit(r.Name)
		}

		if diff := cmp.Diff(want, r); diff != "" || (i != 120 && r.Commit == "") {
			t.Errorf("repository %d (-want +got):\n%s", i, diff)
		}
	}

	if repos[0].Commit != "" {
		t.Error("Commits changed the slice of the caller")
	}

	mark = len(e.sim.Log())

	if _, err := c.Commits(t.Context(), []github.Repo{{Owner: "acme", Name: `x") { id } #`}}); !errors.Is(err, github.ErrName) || len(e.sim.Log()) != mark {
		t.Errorf("a name with a quote: error %v and %d requests, want ErrName and none", err, len(e.sim.Log())-mark)
	}
}

// TestScanNamedRepositories: a run over named repositories asks for no
// listing, scans each once under the name that the API gives, and applies no
// filter: a repository that the caller names is scanned although it is
// archived. One that does not exist fails and makes the run incomplete.
func TestScanNamedRepositories(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { eightRepos(c); c.ArchivedPercent = 100 }, nil)
	one, two := e.sim.Repos()[1].Name, e.sim.Repos()[5].Name
	p := newPipe(t)

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{
		Repos:    []string{"acme/" + two, "Acme/" + strings.ToUpper(one), "acme/" + one, "acme/absent"},
		Pipeline: p.run,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	got := map[string]string{}
	for _, o := range res.Repos {
		got[o.Unit] = o.Status
	}

	want := map[string]string{
		"github.com/acme/" + one: github.StatusDone, "github.com/acme/" + two: github.StatusDone, "github.com/acme/absent": github.StatusFailed,
	}
	if diff := cmp.Diff(want, got); diff != "" || len(res.Repos) != 3 || res.Complete {
		t.Errorf("%d outcomes, complete %v (-want +got):\n%s", len(res.Repos), res.Complete, diff)
	}

	for _, o := range res.Repos {
		if o.Status == github.StatusDone && (!o.Repo.Archived || o.Repo.DefaultBranch != "main" || o.Repo.Visibility == "" || o.SHA != e.commit(o.Repo.Name)) {
			t.Errorf("repository %+v at %q: not what the API says of it", o.Repo, o.SHA)
		}
	}

	if i := slices.IndexFunc(e.wire.sent(), func(s sent) bool { return strings.HasPrefix(s.Path, "/orgs/") }); i >= 0 {
		t.Error("the run listed an organisation")
	}
}

// TestScanNamedRepositoriesRefused: a name that is not owner/name, and an
// organisation together with names, is refused before any request.
func TestScanNamedRepositoriesRefused(t *testing.T) {
	t.Parallel()

	e := setup(t, eightRepos, nil)

	for _, bad := range []string{"", "acme", "acme/", "/app", "acme/app/sub", "acme/..", `acme/a"b`, "acme/a b", "acme/a?b"} {
		if _, err := e.client(t, nil).Scan(t.Context(), github.Options{Repos: []string{"acme/app", bad}, Pipeline: newPipe(t).run}); !errors.Is(err, github.ErrName) {
			t.Errorf("repository %q: error %v, want ErrName", bad, err)
		}
	}

	if _, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Repos: []string{"acme/app"}, Pipeline: newPipe(t).run}); !errors.Is(err, github.ErrTarget) {
		t.Errorf("an organisation and a repository: error %v, want ErrTarget", err)
	}

	if n := len(e.sim.Log()); n != 0 {
		t.Errorf("refused runs sent %d requests", n)
	}
}
