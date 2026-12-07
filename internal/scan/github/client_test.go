// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
)

// marker stands in for the token. It is not a credential; the tests search
// for it in everything the client writes or returns.
const marker = "marker-7f3a-not-a-real-credential"

func start() time.Time { return time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC) }

// sent is one request as it left the client.
type sent struct {
	Method, Host, Path, Query, IfNoneMatch, Auth, Body string
}

// wire is the transport of the tests: it hands each request to the handler
// in process, so that no socket is opened, and records what was sent. The
// /api/v3 prefix of a GitHub Enterprise Server is removed for the handler.
type wire struct {
	h    http.Handler
	hold func(sent) // called while the request is in flight; may be nil

	mu   sync.Mutex
	reqs []sent
}

func (w *wire) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}

	s := sent{
		Method: r.Method, Host: r.URL.Host, Path: r.URL.Path, Query: r.URL.RawQuery,
		IfNoneMatch: r.Header.Get("If-None-Match"), Auth: r.Header.Get("Authorization"), Body: string(body),
	}

	w.mu.Lock()
	w.reqs = append(w.reqs, s)
	w.mu.Unlock()

	if w.hold != nil {
		w.hold(s)
	}

	in := r.Clone(r.Context())
	in.Body = io.NopCloser(bytes.NewReader(body))
	in.Host, in.TLS = r.URL.Host, &tls.ConnectionState{}
	in.URL.Path = strings.TrimPrefix(in.URL.Path, "/api/v3")

	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, in)

	res := rec.Result()
	res.Request = r

	return res, nil
}

func (w *wire) sent() []sent {
	w.mu.Lock()
	defer w.mu.Unlock()

	return slices.Clone(w.reqs)
}

// planted are the catalogue files of the simulated repositories: each
// repository holds about half of them.
func planted() []ghsim.File {
	return []ghsim.File{
		{Path: ".mcp.json", Content: []byte(`{"mcpServers":{}}` + "\n")},
		{Path: ".claude/settings.json", Content: []byte(`{"permissions":{}}` + "\n")},
		{Path: ".claude/skills/review/SKILL.md", Content: []byte("# Review\n")},
		{Path: ".github/workflows/ci.yml", Content: []byte("on: push\n")},
		{Path: ".cursor/rules/base.mdc", Content: []byte("Always answer briefly.\n")},
		{Path: "docs/guide/AGENTS.md", Content: []byte("# Agents\n")},
		{Path: ".claude/blob.bin", Content: []byte{0, 1, 2, 3}},                          // binary: refetched raw
		{Path: ".claude/large.md", Content: bytes.Repeat([]byte("large\n"), 100<<10)},    // truncated by GraphQL
		{Path: `.claude/odd"name.json`, Content: []byte(`{"quote":"in the file name"}`)}, // not safe in a query
	}
}

// want is the content the simulator serves for a path of a repository.
func (e *env) want(repo, p string) []byte {
	var k int

	switch _, err := fmt.Sscanf(p, "filler/f%05d.txt", &k); {
	case p == "README.md":
		return []byte("# " + repo + "\n\nSynthetic repository of the example organisation.\n")
	case err == nil:
		return fmt.Appendf(nil, "filler %d of %s\n", k, repo)
	}

	for _, f := range e.files {
		if f.Path == p {
			return f.Content
		}
	}

	return nil
}

// env is one simulated organisation with a fake clock and a client
// configuration that reaches it without the network.
type env struct {
	sim   *ghsim.Server
	clock *ghsim.Clock
	wire  *wire
	files []ghsim.File

	mu     sync.Mutex
	sleeps []time.Duration
	warns  []string
}

// setup builds the organisation acme with 30 small repositories; mutate
// changes the simulator, wrap puts a handler in front of it.
func setup(t *testing.T, mutate func(*ghsim.Config), wrap func(http.Handler) http.Handler) *env {
	t.Helper()

	e := &env{clock: ghsim.NewClock(start()), files: planted()}
	cfg := ghsim.Config{
		Org: "acme", Seed: 7, Repos: 30, MinEntries: 14, MaxEntries: 90, TruncatedPercent: 20,
		ArchivedPercent: 10, ForkPercent: 10, Latency: 150 * time.Millisecond, PrimaryLimit: 5000,
		Files: e.files, Clock: e.clock,
	}

	if mutate != nil {
		mutate(&cfg)
	}

	sim, err := ghsim.New(cfg)
	if err != nil {
		t.Fatalf("ghsim.New: %v", err)
	}

	var h http.Handler = sim
	if wrap != nil {
		h = wrap(sim)
	}

	e.sim, e.wire = sim, &wire{h: h}

	return e
}

func (e *env) config() github.Config {
	return github.Config{
		LookupEnv: func(name string) (string, bool) { return marker, name == "GITHUB_TOKEN" },
		Transport: e.wire,
		Now:       e.clock.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			e.mu.Lock()
			e.sleeps = append(e.sleeps, d)
			e.mu.Unlock()
			e.clock.Advance(d)

			return ctx.Err()
		},
		Warn: func(msg string) {
			e.mu.Lock()
			e.warns = append(e.warns, msg)
			e.mu.Unlock()
		},
	}
}

func (e *env) client(t *testing.T, mutate func(*github.Config)) *github.Client {
	t.Helper()

	cfg := e.config()
	if mutate != nil {
		mutate(&cfg)
	}

	c, err := github.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return c
}

func (e *env) commit(name string) string {
	for _, r := range e.sim.Repos() {
		if r.Name == name {
			return r.Commit
		}
	}

	return ""
}

// scanAll uses the client as organisation mode does, one request after the
// other: the listing, then the tree and every blob of each repository. It
// returns the blobs by "repository/path" and every error it met.
func scanAll(ctx context.Context, e *env, c *github.Client) (map[string][]byte, []error) {
	got, errs := map[string][]byte{}, []error(nil)

	repos, _, err := c.ListRepos(ctx, "acme", github.Filter{IncludeArchived: true, IncludeForks: true})
	if err != nil {
		return got, []error{err}
	}

	for _, r := range repos {
		tree, err := c.Tree(ctx, r)
		if err != nil {
			errs = append(errs, err)

			continue
		}

		var paths []string

		for _, en := range tree.Entries {
			if en.Type == "blob" {
				paths = append(paths, en.Path)
			}
		}

		blobs, err := c.Blobs(ctx, r, e.commit(r.Name), paths)
		if err != nil {
			errs = append(errs, err)
		}

		for p, b := range blobs {
			got[r.Name+"/"+p] = b
		}
	}

	return got, errs
}

func names(repos []github.Repo) []string {
	var out []string
	for _, r := range repos {
		out = append(out, r.Name)
	}

	return out
}

// rewriting passes each answer body of next through change.
func rewriting(next http.Handler, change func(r *http.Request, body []byte) []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)

		for k, v := range rec.Header() {
			w.Header()[k] = v
		}

		w.WriteHeader(rec.Code)
		_, _ = w.Write(change(r, rec.Body.Bytes()))
	})
}

// reversed answers the listing with the repositories of each page in the
// opposite order, so that sorting is the client's work.
func reversed(next http.Handler) http.Handler {
	return rewriting(next, func(r *http.Request, body []byte) []byte {
		var page []json.RawMessage
		if strings.HasSuffix(r.URL.Path, "/repos") && json.Unmarshal(body, &page) == nil {
			slices.Reverse(page)

			body, _ = json.Marshal(page)
		}

		return body
	})
}

// cutText gives a binary or truncated blob of a GraphQL answer a text, as
// GitHub does for a truncated one. That text is not the file.
func cutText(next http.Handler) http.Handler {
	return rewriting(next, func(r *http.Request, body []byte) []byte {
		var ans struct {
			Data struct {
				Repository map[string]map[string]any `json:"repository"`
				RateLimit  any                       `json:"rateLimit"`
			} `json:"data"`
		}

		if r.URL.Path == "/graphql" && json.Unmarshal(body, &ans) == nil {
			for _, blob := range ans.Data.Repository {
				if blob["isBinary"] == true || blob["isTruncated"] == true {
					blob["text"] = "the first part only"
				}
			}

			body, _ = json.Marshal(ans)
		}

		return body
	})
}

// TestListFollowsPagesFiltersSortsAndCuts covers the listing of scan-engine
// §2.10 step 1: every page, include and exclude globs on owner/name,
// archived and forks, the order by name and the cut at the maximum.
func TestListFollowsPagesFiltersSortsAndCuts(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.Repos = 250 }, reversed)
	c := e.client(t, nil)
	glob := func(pattern string) func(ghsim.Repo) bool {
		return func(r ghsim.Repo) bool {
			ok, _ := path.Match(pattern, r.Name)

			return ok
		}
	}
	plain := func(r ghsim.Repo) bool { return !r.Archived && !r.Fork }

	for _, tc := range []struct {
		name   string
		filter github.Filter
		keep   func(ghsim.Repo) bool
		cut    int
	}{
		{"default skips archived and forks", github.Filter{}, plain, 0},
		{"archived", github.Filter{IncludeArchived: true}, func(r ghsim.Repo) bool { return !r.Fork }, 0},
		{"forks", github.Filter{IncludeForks: true}, func(r ghsim.Repo) bool { return !r.Archived }, 0},
		{"both", github.Filter{IncludeArchived: true, IncludeForks: true}, func(ghsim.Repo) bool { return true }, 0},
		{
			"include",
			github.Filter{Include: []string{"acme/example-00?", "acme/example-2*"}},
			func(r ghsim.Repo) bool { return plain(r) && (glob("example-00?")(r) || glob("example-2*")(r)) }, 0,
		},
		{
			"exclude",
			github.Filter{Exclude: []string{"*/example-1*"}},
			func(r ghsim.Repo) bool { return plain(r) && !glob("example-1*")(r) }, 0,
		},
		{
			"include and exclude",
			github.Filter{Include: []string{"acme/example-0*"}, Exclude: []string{"acme/example-00[1-5]"}},
			func(r ghsim.Repo) bool { return plain(r) && glob("example-0*")(r) && !glob("example-00[1-5]")(r) }, 0,
		},
		{"doublestar", github.Filter{Include: []string{"**"}}, plain, 0},
		{"doublestar owner", github.Filter{Include: []string{"**/example-10?"}}, func(r ghsim.Repo) bool { return plain(r) && glob("example-10?")(r) }, 0},
		{"other owner", github.Filter{Include: []string{"other/**"}}, func(ghsim.Repo) bool { return false }, 0},
		{"owner only does not match", github.Filter{Include: []string{"acme"}}, func(ghsim.Repo) bool { return false }, 0},
		{"cut", github.Filter{MaxRepos: 10}, plain, 10},
		{"cut default", github.Filter{IncludeArchived: true, IncludeForks: true}, func(ghsim.Repo) bool { return true }, github.DefaultMaxRepos},
	} {
		var wantNames []string

		for _, r := range e.sim.Repos() {
			if tc.keep(r) {
				wantNames = append(wantNames, r.Name)
			}
		}

		slices.Sort(wantNames)

		matched := len(wantNames)
		if tc.cut > 0 && matched > tc.cut {
			wantNames = wantNames[:tc.cut]
		}

		repos, n, err := c.ListRepos(t.Context(), "acme", tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		if diff := cmp.Diff(wantNames, names(repos)); diff != "" || n != matched {
			t.Errorf("%s: matched = %d, want %d; names (-want +got):\n%s", tc.name, n, matched, diff)
		}
	}

	var queries []string

	for _, s := range e.wire.sent()[:3] {
		queries = append(queries, s.Method+" "+s.Path+"?"+s.Query)
	}

	wantQueries := []string{
		"GET /orgs/acme/repos?type=all&per_page=100",
		"GET /orgs/acme/repos?page=2&per_page=100&type=all",
		"GET /orgs/acme/repos?page=3&per_page=100&type=all",
	}
	if diff := cmp.Diff(wantQueries, queries); diff != "" {
		t.Errorf("requests of one listing (-want +got):\n%s", diff)
	}

	repos, _, err := c.ListRepos(t.Context(), "acme", github.Filter{IncludeArchived: true, IncludeForks: true})
	if err != nil || len(repos) != 250 || repos[0].Owner != "acme" || repos[0].DefaultBranch != "main" {
		t.Fatalf("250 repositories: got %d, first %+v, err %v", len(repos), repos[:min(1, len(repos))], err)
	}

	for _, bad := range []github.Filter{{Include: []string{"acme/[a"}}, {Exclude: []string{""}}} {
		if _, _, err := c.ListRepos(t.Context(), "acme", bad); !errors.Is(err, github.ErrPattern) {
			t.Errorf("filter %+v: err = %v, want ErrPattern", bad, err)
		}
	}

	if _, _, err := c.ListRepos(t.Context(), "no such/org", github.Filter{}); err == nil {
		t.Error("an organisation name with a space and a slash was accepted")
	}
}

// TestRateLimitsHonouredInAFullRun runs a whole organisation against the
// simulator: no request is sent while x-ratelimit-remaining is 0 and every
// retry-after is honoured, read from the simulator's request log.
func TestRateLimitsHonouredInAFullRun(t *testing.T) {
	t.Parallel()

	inject := []ghsim.Injection{
		{At: 5, Status: http.StatusForbidden, RetryAfter: 60},
		{At: 40, Status: http.StatusTooManyRequests, RetryAfter: 120},
		{At: 41, Status: http.StatusForbidden, RetryAfter: 30},
	}
	e := setup(t, func(c *ghsim.Config) { c.PrimaryLimit, c.Inject = 25, inject }, nil)

	got, errs := scanAll(t.Context(), e, e.client(t, nil))
	if len(errs) != 0 || len(got) < 100 {
		t.Fatalf("run: %d blobs, errors %v", len(got), errs)
	}

	for k, b := range got {
		repo, p, _ := strings.Cut(k, "/")
		if !bytes.Equal(b, e.want(repo, p)) {
			t.Fatalf("%s: content differs from the planted file", k)
		}
	}

	log := e.sim.Log()
	exhausted, limited := 0, 0

	for _, l := range log {
		if l.RemainingBefore == 0 {
			t.Errorf("request %d (%s %s) was sent while x-ratelimit-remaining was 0", l.Seq, l.Method, l.Path)
		}

		if l.Remaining == 0 {
			exhausted++
		}

		if l.Status == http.StatusForbidden || l.Status == http.StatusTooManyRequests {
			limited++
		}
	}

	for _, in := range inject {
		hit := log[in.At-1]
		if hit.Seq != in.At || hit.Status != in.Status {
			t.Fatalf("request %d: status %d, want the injected %d", in.At, hit.Status, in.Status)
		}

		if next := log[in.At]; next.At.Sub(hit.At) < time.Duration(in.RetryAfter)*time.Second {
			t.Errorf("request %d came %s after a retry-after of %d s", next.Seq, next.At.Sub(hit.At), in.RetryAfter)
		}
	}

	// Not vacuous: both primary limits ran out more than once, the client
	// waited for the reset, and only the injected answers were refusals.
	if elapsed := e.clock.Now().Sub(start()); exhausted < 4 || limited != len(inject) || elapsed < 2*time.Hour {
		t.Errorf("exhausted %d times, %d refusals (want %d), simulated time %s", exhausted, limited, len(inject), elapsed)
	}

	t.Logf("%d requests, %d blobs, remaining reached 0 %d times, %d refusals, simulated time %s",
		len(log), len(got), exhausted, limited, e.clock.Now().Sub(start()))
}

// refusing answers the first n requests with 403 and no retry-after, as a
// secondary limit without a hint does.
func refusing(n int) func(http.Handler) http.Handler {
	var mu sync.Mutex

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n--
			refuse := n >= 0
			mu.Unlock()

			if refuse {
				w.Header().Set("X-RateLimit-Remaining", "4000")
				w.Header().Set("X-RateLimit-Reset", "1900000000")
				w.WriteHeader(http.StatusForbidden)

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// TestBackOffDoublesToFifteenMinutesThenRateLimited covers the back-off of
// scan-engine §2.10: 60 s doubling to 15 minutes, at most 6 retries, then
// github_rate_limited.
func TestBackOffDoublesToFifteenMinutesThenRateLimited(t *testing.T) {
	t.Parallel()

	sec := func(s ...int) []time.Duration {
		out := make([]time.Duration, len(s))
		for i, v := range s {
			out[i] = time.Duration(v) * time.Second
		}

		return out
	}

	e := setup(t, nil, refusing(3))

	repos, _, err := e.client(t, nil).ListRepos(t.Context(), "acme", github.Filter{})
	if err != nil || len(repos) == 0 {
		t.Fatalf("after 3 refusals: %d repositories, err %v", len(repos), err)
	}

	if diff := cmp.Diff(sec(60, 120, 240), e.sleeps); diff != "" {
		t.Errorf("waits before the answer (-want +got):\n%s", diff)
	}

	e = setup(t, nil, refusing(1000))

	_, _, err = e.client(t, nil).ListRepos(t.Context(), "acme", github.Filter{})
	if !errors.Is(err, github.ErrRateLimited) || !strings.Contains(err.Error(), "github_rate_limited") {
		t.Fatalf("err = %v, want ErrRateLimited naming github_rate_limited", err)
	}

	if diff := cmp.Diff(sec(60, 120, 240, 480, 900, 900), e.sleeps); diff != "" {
		t.Errorf("waits of 6 retries (-want +got):\n%s", diff)
	}

	if n := len(e.wire.sent()); n != 7 {
		t.Errorf("requests = %d, want the first and 6 retries", n)
	}
}

// TestRedirectToAnotherHostRefused checks that a redirect from the API host
// to another host aborts the request with a diagnostic, and the two other
// ways an address of a second host could arrive: the next page of a listing
// and the configured address.
func TestRedirectToAnotherHostRefused(t *testing.T) {
	t.Parallel()

	const other = "https://elsewhere.example.com/orgs/acme/repos"

	redirect := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other, http.StatusFound)
		})
	}
	nextPage := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", `<`+other+`?page=2>; rel="next"`)
			next.ServeHTTP(w, r)
		})
	}

	for name, tc := range map[string]struct {
		wrap func(http.Handler) http.Handler
		want error
	}{
		"redirect":  {redirect, github.ErrRedirect},
		"next page": {nextPage, github.ErrHost},
	} {
		e := setup(t, nil, tc.wrap)

		repos, _, err := e.client(t, nil).ListRepos(t.Context(), "acme", github.Filter{})
		if !errors.Is(err, tc.want) || repos != nil {
			t.Errorf("%s: %d repositories, err = %v, want %v", name, len(repos), err, tc.want)
		}

		if err != nil && strings.Contains(err.Error(), "elsewhere") {
			t.Errorf("%s: the diagnostic repeats the address of the answer: %v", name, err)
		}

		for _, s := range e.wire.sent() {
			if s.Host != "api.github.com" {
				t.Errorf("%s: a request went to %s", name, s.Host)
			}
		}
	}

	e := setup(t, nil, nil)

	for _, u := range []string{
		"http://api.github.com", "https://api.github.com/api/v3", "https://ghe.example.com", "https://ghe.example.com/api",
		"https://user@ghe.example.com/api/v3", "https://ghe.example.com/api/v3?x=1", "ghe.example.com/api/v3", "https:///api/v3", "://",
	} {
		cfg := e.config()
		cfg.APIURL = u

		if _, err := github.New(cfg); !errors.Is(err, github.ErrHost) {
			t.Errorf("API URL %q: err = %v, want ErrHost", u, err)
		}
	}
}

// TestEnterpriseServerPaths checks the two addresses of a GitHub Enterprise
// Server: REST below /api/v3 and GraphQL at /api/graphql, on that host only.
func TestEnterpriseServerPaths(t *testing.T) {
	t.Parallel()

	e := setup(t, nil, nil)
	c := e.client(t, func(c *github.Config) { c.APIURL = "https://ghe.example.com/api/v3/" })

	repos, _, err := c.ListRepos(t.Context(), "acme", github.Filter{})
	if err != nil || len(repos) == 0 {
		t.Fatalf("ListRepos: %d repositories, err %v", len(repos), err)
	}

	if _, err := c.Blobs(t.Context(), repos[0], e.commit(repos[0].Name), []string{"README.md"}); err != nil {
		t.Fatalf("Blobs: %v", err)
	}

	var got []string
	for _, s := range e.wire.sent() {
		got = append(got, s.Method+" "+s.Host+s.Path)
	}

	if diff := cmp.Diff([]string{"GET ghe.example.com/api/v3/orgs/acme/repos", "POST ghe.example.com/api/graphql"}, got); diff != "" {
		t.Errorf("requests (-want +got):\n%s", diff)
	}
}

// TestTreeWithTruncatedFallback covers step 2: one recursive request, and
// for a truncated tree the six configuration directories fetched by tree
// SHA without recursion.
func TestTreeWithTruncatedFallback(t *testing.T) {
	t.Parallel()

	e := setup(t, nil, nil)
	whole := setup(t, func(c *ghsim.Config) { c.TruncatedPercent = 0 }, nil) // the same repositories, never truncated
	c, ref := e.client(t, nil), whole.client(t, nil)
	truncated := 0

	for _, r := range e.sim.Repos() {
		repo := github.Repo{Owner: "acme", Name: r.Name, DefaultBranch: "main"}
		before := len(e.wire.sent())

		tree, err := c.Tree(t.Context(), repo)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}

		full, err := ref.Tree(t.Context(), repo)
		if err != nil || full.Truncated || len(full.Entries) != r.Entries {
			t.Fatalf("%s: whole tree has %d of %d entries, truncated %v, err %v", r.Name, len(full.Entries), r.Entries, full.Truncated, err)
		}

		wantEntries := full.Entries
		if r.Truncated {
			truncated++
			wantEntries = nil

			for _, en := range full.Entries {
				top, _, nested := strings.Cut(en.Path, "/")
				if !nested || slices.Contains([]string{".github", ".claude", ".cursor", ".codex", ".vscode", ".devcontainer"}, top) {
					wantEntries = append(wantEntries, en)
				}
			}
		}

		if diff := cmp.Diff(wantEntries, tree.Entries); diff != "" || tree.Truncated != r.Truncated {
			t.Errorf("%s: truncated = %v, want %v; entries (-want +got):\n%s", r.Name, tree.Truncated, r.Truncated, diff)
		}

		reqs := e.wire.sent()[before:]
		if reqs[0].Path != "/repos/acme/"+r.Name+"/git/trees/main" || reqs[0].Query != "recursive=1" || (!r.Truncated && len(reqs) != 1) {
			t.Errorf("%s: %d requests, first %s?%s", r.Name, len(reqs), reqs[0].Path, reqs[0].Query)
		}

		for _, s := range reqs[1:] {
			if s.Query != "" {
				t.Errorf("%s: subtree request %s?%s is recursive", r.Name, s.Path, s.Query)
			}
		}
	}

	if truncated == 0 {
		t.Fatal("no truncated repository in the organisation")
	}
}

// TestBlobsBatchedBy25WithRawRefetch covers step 4: GraphQL queries of at
// most 25 aliases, and the raw contents request for a binary blob, a
// truncated one and a path that cannot stand in a query.
func TestBlobsBatchedBy25WithRawRefetch(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.TruncatedPercent = 0 }, cutText)

	got, errs := scanAll(t.Context(), e, e.client(t, nil))
	if len(errs) != 0 {
		t.Fatalf("run: %v", errs)
	}

	total, raw := 0, map[string]int{}

	for _, r := range e.sim.Repos() {
		total += r.Entries
	}

	for k, b := range got {
		repo, p, _ := strings.Cut(k, "/")
		if !bytes.Equal(b, e.want(repo, p)) || len(b) == 0 {
			t.Errorf("%s: content differs from the planted file", k)
		}
	}

	full, most := 0, 0

	for _, s := range e.wire.sent() {
		switch _, p, ok := strings.Cut(s.Path, "/contents/"); {
		case s.Path == "/graphql":
			n := strings.Count(s.Body, "object(expression:")
			most = max(most, n)

			if n == 25 {
				full++
			}

			if s.Method != http.MethodPost || !strings.Contains(s.Body, "rateLimit") || strings.Contains(s.Body, "odd") {
				t.Errorf("GraphQL request: method %s, body %.80q", s.Method, s.Body)
			}
		case ok:
			raw[p]++

			if !strings.HasPrefix(s.Query, "ref=") || len(s.Query) != len("ref=")+40 {
				t.Errorf("contents request for %s without the commit: %q", p, s.Query)
			}
		}
	}

	if most != 25 || full < 10 {
		t.Errorf("largest query has %d aliases, %d queries have 25; want 25 and at least 10", most, full)
	}

	if len(raw) != 3 || raw[".claude/blob.bin"] == 0 || raw[".claude/large.md"] == 0 || raw[`.claude/odd"name.json`] == 0 {
		t.Errorf("raw contents requests by path = %v, want only the binary, the large and the odd-named file", raw)
	}

	if dirs := total - len(got); len(got) < 500 || dirs <= 0 {
		t.Errorf("%d blobs of %d entries", len(got), total)
	}

	c := e.client(t, nil)
	repo := github.Repo{Owner: "acme", Name: "example-001", DefaultBranch: "main"}

	if _, err := c.Blobs(t.Context(), repo, e.commit("example-001"), []string{"README.md", "no/such/file"}); !errors.Is(err, github.ErrStatus) {
		t.Errorf("a file that is not in the repository: err = %v, want ErrStatus", err)
	}

	if _, err := c.Blobs(t.Context(), github.Repo{Owner: "acme", Name: `x") { id } #`}, "main", []string{"README.md"}); err == nil {
		t.Error("a repository name that would change the query was accepted")
	}
}

// TestConditionalRequestsWithCacheDir covers the cache: without a directory
// nothing is conditional; with one, the second run sends If-None-Match, is
// answered 304 at no cost and returns the same data.
func TestConditionalRequestsWithCacheDir(t *testing.T) {
	t.Parallel()

	const odd = `.claude/odd"name.json` // fetched with a contents request, which can be conditional

	org := func(c *ghsim.Config) { c.Repos, c.TruncatedPercent = 120, 0 }
	e, probe := setup(t, org, nil), setup(t, org, nil)
	dir := filepath.Join(t.TempDir(), "cache")

	var repo github.Repo

	for _, r := range probe.sim.Repos() {
		repo = github.Repo{Owner: "acme", Name: r.Name, DefaultBranch: "main"}

		tree, err := probe.client(t, nil).Tree(t.Context(), repo)
		if err != nil {
			t.Fatalf("Tree: %v", err)
		}

		if slices.ContainsFunc(tree.Entries, func(en github.Entry) bool { return en.Path == odd }) {
			break
		}
	}

	run := func(cacheDir string) []any {
		c := e.client(t, func(c *github.Config) { c.CacheDir = cacheDir })

		repos, _, err := c.ListRepos(t.Context(), "acme", github.Filter{})
		if err != nil {
			t.Fatalf("ListRepos: %v", err)
		}

		tree, err := c.Tree(t.Context(), repo)
		if err != nil {
			t.Fatalf("Tree: %v", err)
		}

		blobs, err := c.Blobs(t.Context(), repo, e.commit(repo.Name), []string{odd})
		if err != nil || !bytes.Equal(blobs[odd], e.want(repo.Name, odd)) {
			t.Fatalf("Blobs: %d files, err %v", len(blobs), err)
		}

		return []any{names(repos), tree, blobs}
	}

	plain, cold := run(""), run(dir)
	first := len(e.sim.Log())
	warm := run(dir)

	if diff := cmp.Diff([]any{plain, plain}, []any{cold, warm}); diff != "" {
		t.Errorf("runs differ (-uncached +cached):\n%s", diff)
	}

	for i, s := range e.wire.sent() {
		if (s.IfNoneMatch != "") != (i >= first) {
			t.Errorf("request %d (%s): If-None-Match = %q", i+1, s.Path, s.IfNoneMatch)
		}
	}

	for _, l := range e.sim.Log()[first:] {
		if l.Status != http.StatusNotModified || l.Remaining != l.RemainingBefore {
			t.Errorf("request %d (%s): status %d, remaining %d -> %d; want 304 at no cost", l.Seq, l.Path, l.Status, l.RemainingBefore, l.Remaining)
		}
	}

	info, err := os.Stat(dir)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		t.Fatalf("cache directory: %v, want mode 0700", err)
	}

	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 4 || len(e.sim.Log()) != 12 { // two listing pages, the tree, the file
		t.Fatalf("cache files = %d, want 4; requests = %d, want 12 (err %v)", len(files), len(e.sim.Log()), err)
	}

	for _, f := range files {
		if fi, err := f.Info(); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
			t.Errorf("cache file %s: %v, want mode 0600", f.Name(), err)
		}
	}
}

// TestAtMostFourInFlightSerialPerEndpoint holds every request in the
// transport while 12 callers press on three endpoints, and counts the
// requests in flight: one per endpoint, so three here, and never more than 4.
func TestAtMostFourInFlightSerialPerEndpoint(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.TruncatedPercent = 0 }, nil)
	c := e.client(t, nil)
	repo := func(i int) github.Repo {
		return github.Repo{Owner: "acme", Name: fmt.Sprintf("example-%03d", i+1), DefaultBranch: "main"}
	}

	// One answer per rate-limit resource first: until the client knows the
	// remaining budget it sends one request at a time.
	if _, err := c.Tree(t.Context(), repo(0)); err != nil {
		t.Fatalf("Tree: %v", err)
	}

	if _, err := c.Blobs(t.Context(), repo(0), e.commit(repo(0).Name), []string{"README.md"}); err != nil {
		t.Fatalf("Blobs: %v", err)
	}

	var (
		mu       sync.Mutex
		inFlight = map[string]int{}
		most     = map[string]int{}
	)

	e.wire.hold = func(s sent) {
		k := "list"

		switch {
		case s.Path == "/graphql":
			k = "graphql"
		case strings.Contains(s.Path, "/git/trees/"):
			k = "tree"
		}

		mu.Lock()
		inFlight[k]++
		inFlight["all"]++
		most[k], most["all"] = max(most[k], inFlight[k]), max(most["all"], inFlight["all"])
		mu.Unlock()

		// Stay in flight until the three endpoints overlap, then a little
		// longer, so that a request the client should hold back would show.
		for spin, extra := 0, 0; spin < 1_000_000 && extra < 200; spin++ {
			mu.Lock()
			if most["all"] >= 3 {
				extra++
			}
			mu.Unlock()
			runtime.Gosched()
		}

		mu.Lock()
		inFlight[k]--
		inFlight["all"]--
		mu.Unlock()
	}

	var wg sync.WaitGroup

	for i := range 12 {
		wg.Go(func() {
			var err error

			switch i % 3 {
			case 0:
				_, _, err = c.ListRepos(t.Context(), "acme", github.Filter{})
			case 1:
				_, err = c.Tree(t.Context(), repo(i))
			default:
				_, err = c.Blobs(t.Context(), repo(i), e.commit(repo(i).Name), []string{"README.md"})
			}

			if err != nil {
				t.Errorf("caller %d: %v", i, err)
			}
		})
	}

	wg.Wait()

	if diff := cmp.Diff(map[string]int{"all": 3, "list": 1, "tree": 1, "graphql": 1}, most); diff != "" {
		t.Errorf("most requests in flight (-want +got):\n%s", diff)
	}

	if n := len(e.wire.sent()); n != 14 {
		t.Errorf("requests = %d, want 14", n)
	}

	for _, l := range e.sim.Log() {
		if l.RemainingBefore == 0 || l.Status != http.StatusOK {
			t.Errorf("request %d: status %d with remaining %d", l.Seq, l.Status, l.RemainingBefore)
		}
	}
}

// TestOversizedAndEndlessAnswersRefused feeds the client what a broken or
// hostile API host could send: a file above the size limit, a tree that
// never ends, and an answer that is not JSON. Each ends in an error and
// returns nothing.
func TestOversizedAndEndlessAnswersRefused(t *testing.T) {
	t.Parallel()

	bomb := func(http.Handler) http.Handler {
		n := 0

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/contents/"):
				_, _ = w.Write(make([]byte, github.MaxBlob+1))
			case strings.Contains(r.URL.Path, "/git/trees/"):
				n++ // every tree holds .github again, under a new SHA
				_, _ = fmt.Fprintf(w, `{"sha":"s%d","truncated":true,"tree":[{"path":".github","type":"tree","sha":"s%d"}]}`, n, n+1)
			default:
				_, _ = w.Write([]byte("<html>not the API</html>"))
			}
		})
	}

	e := setup(t, nil, bomb)
	c := e.client(t, nil)
	repo := github.Repo{Owner: "acme", Name: "example-001", DefaultBranch: "main"}

	if blobs, err := c.Blobs(t.Context(), repo, "main", []string{`odd"name`}); !errors.Is(err, github.ErrTooLarge) || blobs != nil {
		t.Errorf("a file above the limit: %d files, err = %v, want ErrTooLarge", len(blobs), err)
	}

	tree, err := c.Tree(t.Context(), repo)
	if !errors.Is(err, github.ErrTooLarge) || len(tree.Entries) != 0 {
		t.Errorf("an endless tree: %d entries, err = %v, want ErrTooLarge", len(tree.Entries), err)
	}

	if n := len(e.wire.sent()); n != 502 { // the file, the recursive tree, 500 subtrees
		t.Errorf("requests = %d, want 502", n)
	}

	if repos, _, err := c.ListRepos(t.Context(), "acme", github.Filter{}); !errors.Is(err, github.ErrStatus) || repos != nil {
		t.Errorf("a listing that is not JSON: %d repositories, err = %v, want ErrStatus", len(repos), err)
	}

	if blobs, err := c.Blobs(t.Context(), repo, "main", []string{"README.md"}); !errors.Is(err, github.ErrStatus) || blobs != nil {
		t.Errorf("a blob batch that is not JSON: %d files, err = %v, want ErrStatus", len(blobs), err)
	}
}
