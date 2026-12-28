// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ghsim_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/github/ghsim"
)

// bearerLine is a synthetic Authorization value. The tests assert it never reaches the log.
const bearerLine = "Bearer sim-placeholder-credential-0001"

func startTime() time.Time { return time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC) }

// fixtures returns the catalogue files of the rule fixtures.
func fixtures(t *testing.T) []ghsim.File {
	t.Helper()

	files, err := ghsim.FixtureFiles(os.DirFS("../../../../rules"))
	if err != nil {
		t.Fatalf("FixtureFiles: %v", err)
	}

	if len(files) == 0 {
		t.Fatal("FixtureFiles returned no files")
	}

	return files
}

// newSim builds the bench-org-300 simulator with seed 1; mutate adjusts the
// configuration before New.
func newSim(t *testing.T, seed uint64, mutate func(*ghsim.Config)) (*ghsim.Server, *ghsim.Clock) {
	t.Helper()

	clock := ghsim.NewClock(startTime())
	cfg := ghsim.Bench300(seed, fixtures(t), clock)

	if mutate != nil {
		mutate(&cfg)
	}

	s, err := ghsim.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return s, clock
}

type answer struct {
	Status int
	Header http.Header
	Body   []byte
}

// call sends one request to the handler; hdr may set or, with an empty value,
// remove a header (Authorization is set unless removed).
func call(t *testing.T, h http.Handler, method, target string, hdr map[string]string, body string) answer {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), method, "http://api.github.test"+target, strings.NewReader(body))
	req.Header.Set("Authorization", bearerLine)

	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return answer{Status: rec.Code, Header: rec.Header(), Body: rec.Body.Bytes()}
}

func get(t *testing.T, h http.Handler, target string) answer {
	t.Helper()

	return call(t, h, http.MethodGet, target, nil, "")
}

func decode(t *testing.T, a answer, v any) {
	t.Helper()

	if err := json.Unmarshal(a.Body, v); err != nil {
		t.Fatalf("decode %d %q: %v", a.Status, a.Body, err)
	}
}

type repoJSON struct {
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Archived      bool   `json:"archived"`
	Fork          bool   `json:"fork"`
	DefaultBranch string `json:"default_branch"`
	Visibility    string `json:"visibility"`
}

type treeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int    `json:"size"`
}

type treeJSON struct {
	SHA       string      `json:"sha"`
	Tree      []treeEntry `json:"tree"`
	Truncated bool        `json:"truncated"`
}

// listAll follows Link rel="next" from the first page and returns the pages.
func listAll(t *testing.T, h http.Handler, first string) [][]repoJSON {
	t.Helper()

	nextLink := regexp.MustCompile(`<http://api\.github\.test([^>]+)>; rel="next"`)

	var pages [][]repoJSON

	for target := first; target != ""; {
		a := get(t, h, target)
		if a.Status != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, a.Status, a.Body)
		}

		var page []repoJSON
		decode(t, a, &page)
		pages = append(pages, page)

		target = ""
		if m := nextLink.FindStringSubmatch(a.Header.Get("Link")); m != nil {
			target = m[1]
		}

		if len(pages) > 50 {
			t.Fatal("pagination does not end")
		}
	}

	return pages
}

func repoByName(t *testing.T, s *ghsim.Server, pred func(ghsim.Repo) bool) ghsim.Repo {
	t.Helper()

	for _, r := range s.Repos() {
		if pred(r) {
			return r
		}
	}

	t.Fatal("no repository matches")

	return ghsim.Repo{}
}

func TestOrganisationListedInThreePages(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, nil)
	pages := listAll(t, s, "/orgs/acme/repos?type=all&per_page=100")

	if len(pages) != 3 {
		t.Fatalf("pages = %d, want 3", len(pages))
	}

	seen := map[string]bool{}
	archived, forks := 0, 0

	for _, p := range pages {
		for _, r := range p {
			if seen[r.Name] || r.FullName != "acme/"+r.Name || r.DefaultBranch != "main" {
				t.Fatalf("bad or repeated repository %+v", r)
			}

			seen[r.Name] = true

			if r.Archived {
				archived++
			}

			if r.Fork {
				forks++
			}
		}
	}

	if len(seen) != 300 || archived == 0 || forks == 0 {
		t.Fatalf("repositories = %d, archived = %d, forks = %d", len(seen), archived, forks)
	}

	t.Logf("organisation acme: %d repositories in %d pages (%d, %d, %d); %d archived, %d forks",
		len(seen), len(pages), len(pages[0]), len(pages[1]), len(pages[2]), archived, forks)
}

// TestPageCountIsNotVacuous is a negative control: one repository more must
// give a fourth page, so the three-page assertion above measures pagination.
func TestPageCountIsNotVacuous(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Repos = 301 })
	if got := len(listAll(t, s, "/orgs/acme/repos?type=all&per_page=100")); got != 4 {
		t.Fatalf("pages = %d, want 4", got)
	}
}

func TestOrganisationShape(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, nil)
	repos := s.Repos()

	truncated, lo, hi := 0, 1<<30, 0

	for _, r := range repos {
		if r.Truncated {
			truncated++
		}

		lo, hi = min(lo, r.Entries), max(hi, r.Entries)
	}

	if len(repos) != 300 || truncated != 30 || lo != 50 || hi != 20000 {
		t.Fatalf("repos = %d, truncated = %d, entries %d..%d; want 300, 30, 50..20000", len(repos), truncated, lo, hi)
	}
}

func TestTreeHasAllEntriesAndCatalogueFiles(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	files := fixtures(t)
	catalogue := map[string][][]byte{}

	for _, f := range files {
		catalogue[f.Path] = append(catalogue[f.Path], f.Content)
	}

	planted := 0

	for _, r := range s.Repos()[:12] {
		if r.Truncated {
			continue
		}

		var tree treeJSON
		decode(t, get(t, s, "/repos/acme/"+r.Name+"/git/trees/main?recursive=1"), &tree)

		if tree.Truncated || len(tree.Tree) != r.Entries {
			t.Fatalf("%s: truncated = %v, entries = %d, want false, %d", r.Name, tree.Truncated, len(tree.Tree), r.Entries)
		}

		for _, e := range tree.Tree {
			// README.md is in every repository, generated unless a fixture
			// variant was planted, so it is not checked here.
			variants, ok := catalogue[e.Path]
			if !ok || e.Type != "blob" || e.Path == "README.md" {
				continue
			}

			a := call(t, s, http.MethodGet, "/repos/acme/"+r.Name+"/contents/"+e.Path+"?ref=main",
				map[string]string{"Accept": "application/vnd.github.raw+json"}, "")
			if a.Status != http.StatusOK || !slices.ContainsFunc(variants, func(v []byte) bool { return bytes.Equal(v, a.Body) }) {
				t.Fatalf("%s/%s: %d, content is not a fixture variant", r.Name, e.Path, a.Status)
			}

			planted++
		}
	}

	if planted == 0 {
		t.Fatal("no catalogue file planted in the first repositories")
	}
}

func TestTruncatedTreeAnsweredWithSubtreeSHAs(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, nil)
	r := repoByName(t, s, func(r ghsim.Repo) bool { return r.Truncated })

	var tree treeJSON
	decode(t, get(t, s, "/repos/acme/"+r.Name+"/git/trees/main?recursive=1"), &tree)

	if !tree.Truncated || len(tree.Tree) >= r.Entries {
		t.Fatalf("truncated = %v with %d of %d entries", tree.Truncated, len(tree.Tree), r.Entries)
	}

	// Following every subtree by SHA, non-recursively, reaches every entry.
	total, subtrees := 0, 0
	queue := []string{tree.SHA}

	for len(queue) > 0 {
		sha := queue[0]
		queue = queue[1:]

		var sub treeJSON
		decode(t, get(t, s, "/repos/acme/"+r.Name+"/git/trees/"+sha), &sub)

		if sub.Truncated || sub.SHA != sha {
			t.Fatalf("subtree %s: truncated = %v, sha = %s", sha, sub.Truncated, sub.SHA)
		}

		for _, e := range sub.Tree {
			total++

			if strings.Contains(e.Path, "/") {
				t.Fatalf("non-recursive subtree returned nested path %q", e.Path)
			}

			if e.Type == "tree" {
				if len(e.SHA) != 40 {
					t.Fatalf("subtree %q has SHA %q", e.Path, e.SHA)
				}

				subtrees++
				queue = append(queue, e.SHA)
			}
		}
	}

	if total != r.Entries {
		t.Fatalf("entries reached through subtrees = %d, want %d", total, r.Entries)
	}

	t.Logf("%s: truncated tree with %d of %d entries; %d subtree SHAs reach all %d entries",
		r.Name, len(tree.Tree), r.Entries, subtrees, total)
}

func TestTwoInjectedSecondaryLimitAnswers(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, nil)
	refused := 0

	for i := 0; i < 600; i++ {
		a := get(t, s, "/orgs/acme/repos?per_page=100&page=1")
		if a.Status == http.StatusOK {
			continue
		}

		ra, err := strconv.Atoi(a.Header.Get("Retry-After"))
		if a.Status != http.StatusForbidden || err != nil || ra <= 0 || !bytes.Contains(a.Body, []byte("secondary rate limit")) {
			t.Fatalf("request %d: %d retry-after %q %s", i+1, a.Status, a.Header.Get("Retry-After"), a.Body)
		}

		refused++

		t.Logf("request %d: injected %d with retry-after %d", i+1, a.Status, ra)
		clock.Advance(time.Duration(ra) * time.Second)
	}

	if refused != 2 {
		t.Fatalf("injected 403 answers = %d, want 2", refused)
	}
}

func TestSecondaryLimitRepeatsUntilRetryAfterAndSupports429(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, func(c *ghsim.Config) {
		c.Inject = []ghsim.Injection{{At: 2, Status: http.StatusTooManyRequests, RetryAfter: 30}}
	})

	want := []int{200, 429, 429}
	for i, w := range want {
		if got := get(t, s, "/orgs/acme/repos").Status; got != w {
			t.Fatalf("request %d = %d, want %d", i+1, got, w)
		}
	}

	clock.Advance(30 * time.Second)

	if got := get(t, s, "/orgs/acme/repos").Status; got != http.StatusOK {
		t.Fatalf("after retry-after = %d, want 200", got)
	}
}

// An unauthenticated request is refused before the limits; it must not use
// up an injection's request number, or the injected answer is lost.
func TestInjectionCountsAuthenticatedRequestsOnly(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) {
		c.Inject = []ghsim.Injection{{At: 2, Status: http.StatusForbidden, RetryAfter: 30}}
	})

	steps := []struct {
		auth bool
		want int
	}{{true, 200}, {false, 401}, {true, 403}}
	for i, st := range steps {
		hdr := map[string]string{}
		if !st.auth {
			hdr["Authorization"] = ""
		}

		a := call(t, s, http.MethodGet, "/orgs/acme/repos", hdr, "")
		if a.Status != st.want {
			t.Fatalf("request %d = %d, want %d", i+1, a.Status, st.want)
		}

		if st.want == http.StatusForbidden && a.Header.Get("Retry-After") != "30" {
			t.Fatalf("retry-after = %q, want 30", a.Header.Get("Retry-After"))
		}
	}
}

func TestPrimaryLimitAndReset(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, func(c *ghsim.Config) { c.PrimaryLimit = 3; c.Inject = nil })
	reset := strconv.FormatInt(startTime().Add(time.Hour).Unix(), 10)

	for i, want := range []string{"2", "1", "0"} {
		a := get(t, s, "/orgs/acme/repos")
		if a.Status != http.StatusOK || a.Header.Get("X-Ratelimit-Remaining") != want ||
			a.Header.Get("X-Ratelimit-Reset") != reset || a.Header.Get("X-Ratelimit-Limit") != "3" {
			t.Fatalf("request %d: %d remaining %q reset %q", i+1, a.Status, a.Header.Get("X-Ratelimit-Remaining"), a.Header.Get("X-Ratelimit-Reset"))
		}
	}

	a := get(t, s, "/orgs/acme/repos")
	if a.Status != http.StatusForbidden || a.Header.Get("X-Ratelimit-Remaining") != "0" ||
		!bytes.Contains(a.Body, []byte("API rate limit exceeded")) {
		t.Fatalf("over the limit: %d %q %s", a.Status, a.Header.Get("X-Ratelimit-Remaining"), a.Body)
	}

	log := s.Log()
	if last := log[len(log)-1]; last.RemainingBefore != 0 || last.Status != http.StatusForbidden {
		t.Fatalf("log does not show the request sent at remaining 0: %+v", last)
	}

	clock.Advance(time.Hour)

	if a := get(t, s, "/orgs/acme/repos"); a.Status != http.StatusOK || a.Header.Get("X-Ratelimit-Remaining") != "2" {
		t.Fatalf("after reset: %d remaining %q", a.Status, a.Header.Get("X-Ratelimit-Remaining"))
	}
}

func TestETagAnswers304WithoutCost(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[3]
	target := "/repos/acme/" + r.Name + "/git/trees/main"

	first := get(t, s, target)
	etag := first.Header.Get("Etag")

	if first.Status != http.StatusOK || etag == "" {
		t.Fatalf("first: %d etag %q", first.Status, etag)
	}

	second := call(t, s, http.MethodGet, target, map[string]string{"If-None-Match": etag}, "")
	if second.Status != http.StatusNotModified || len(second.Body) != 0 ||
		second.Header.Get("X-Ratelimit-Remaining") != first.Header.Get("X-Ratelimit-Remaining") {
		t.Fatalf("conditional: %d body %d remaining %q, want 304, 0, %q", second.Status, len(second.Body),
			second.Header.Get("X-Ratelimit-Remaining"), first.Header.Get("X-Ratelimit-Remaining"))
	}

	stale := call(t, s, http.MethodGet, target, map[string]string{"If-None-Match": `"stale"`}, "")
	if stale.Status != http.StatusOK {
		t.Fatalf("stale etag = %d, want 200", stale.Status)
	}
}

func TestRateLimitAndPermissionHeaders(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0].Name

	cases := []struct{ target, perm string }{
		{"/orgs/acme/repos", "metadata=read"},
		{"/repos/acme/" + r + "/git/trees/main?recursive=1", "contents=read"},
		{"/repos/acme/" + r + "/contents/README.md", "contents=read"},
		{"/repos/acme/" + r + "/actions/permissions/workflow", "administration=read"},
	}

	for _, c := range cases {
		a := get(t, s, c.target)
		for _, h := range []string{"X-Ratelimit-Limit", "X-Ratelimit-Remaining", "X-Ratelimit-Reset", "X-Ratelimit-Used", "X-Ratelimit-Resource"} {
			if a.Header.Get(h) == "" {
				t.Errorf("%s: header %s missing", c.target, h)
			}
		}

		if got := a.Header.Get("X-Accepted-Github-Permissions"); got != c.perm {
			t.Errorf("%s: X-Accepted-GitHub-Permissions = %q, want %q", c.target, got, c.perm)
		}
	}
}

func TestWorkflowPermissions(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0].Name

	var perms struct {
		Default string `json:"default_workflow_permissions"`
	}

	decode(t, get(t, s, "/repos/acme/"+r+"/actions/permissions/workflow"), &perms)

	if perms.Default != "read" && perms.Default != "write" {
		t.Fatalf("default_workflow_permissions = %q", perms.Default)
	}

	denied, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil; c.DenyAdministration = true })

	a := get(t, denied, "/repos/acme/"+r+"/actions/permissions/workflow")
	if a.Status != http.StatusForbidden || a.Header.Get("X-Accepted-Github-Permissions") != "administration=read" {
		t.Fatalf("without administration: %d %q", a.Status, a.Header.Get("X-Accepted-Github-Permissions"))
	}
}

func TestContentsJSONAndRaw(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0].Name

	raw := call(t, s, http.MethodGet, "/repos/acme/"+r+"/contents/README.md",
		map[string]string{"Accept": "application/vnd.github.raw+json"}, "")

	var doc struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		Path     string `json:"path"`
	}

	decode(t, get(t, s, "/repos/acme/"+r+"/contents/README.md"), &doc)

	content, err := base64.StdEncoding.DecodeString(doc.Content)
	if err != nil || raw.Status != http.StatusOK || doc.Encoding != "base64" || doc.Path != "README.md" || !bytes.Equal(content, raw.Body) {
		t.Fatalf("raw %d %q, json %+v (%v)", raw.Status, raw.Body, doc, err)
	}
}

func TestGraphQLBlobBatchWithRateLimit(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0]

	raw := call(t, s, http.MethodGet, "/repos/acme/"+r.Name+"/contents/README.md",
		map[string]string{"Accept": "application/vnd.github.raw+json"}, "")

	query := fmt.Sprintf(`query { rateLimit { cost remaining resetAt }
		r0: repository(owner: "acme", name: %q) {
			f0: object(expression: "%s:README.md") { ... on Blob { byteSize isBinary isTruncated text } }
			f1: object(expression: "main:no/such/file") { ... on Blob { byteSize isBinary isTruncated text } }
		} }`, r.Name, r.Commit)
	body, _ := json.Marshal(map[string]string{"query": query})

	a := call(t, s, http.MethodPost, "/graphql", nil, string(body))

	var out struct {
		Data struct {
			RateLimit struct {
				Cost      int    `json:"cost"`
				Remaining int    `json:"remaining"`
				ResetAt   string `json:"resetAt"`
			} `json:"rateLimit"`
			R0 map[string]*struct {
				ByteSize    int     `json:"byteSize"`
				IsBinary    bool    `json:"isBinary"`
				IsTruncated bool    `json:"isTruncated"`
				Text        *string `json:"text"`
			} `json:"r0"`
		} `json:"data"`
	}

	decode(t, a, &out)

	f0 := out.Data.R0["f0"]
	if a.Status != http.StatusOK || f0 == nil || f0.Text == nil || *f0.Text != string(raw.Body) || f0.ByteSize != len(raw.Body) {
		t.Fatalf("f0: %d %s", a.Status, a.Body)
	}

	if f1, ok := out.Data.R0["f1"]; !ok || f1 != nil {
		t.Fatalf("missing file must be null: %s", a.Body)
	}

	rl := out.Data.RateLimit
	if rl.Cost != 1 || rl.Remaining != 4999 || rl.ResetAt != startTime().Add(time.Hour).Format(time.RFC3339) ||
		a.Header.Get("X-Ratelimit-Resource") != "graphql" {
		t.Fatalf("rateLimit = %+v, resource %q", rl, a.Header.Get("X-Ratelimit-Resource"))
	}
}

// TestGraphQLDefaultBranchAndPush: the default branch of a repository is
// answered with its commit, and null for an unknown repository. The log
// counts the repositories asked for. A push gives the branch another commit;
// the commit before it can still be read.
func TestGraphQLDefaultBranchAndPush(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0]

	head := func() string {
		body, _ := json.Marshal(map[string]string{"query": fmt.Sprintf(`query {
			r0: repository(owner: "acme", name: %q) { nameWithOwner isArchived defaultBranchRef { name target { oid } } }
			r1: repository(owner: "acme", name: "absent") { nameWithOwner defaultBranchRef { name target { oid } } } }`, r.Name)})

		var out struct {
			Data map[string]*struct {
				NameWithOwner    string `json:"nameWithOwner"`
				IsArchived       bool   `json:"isArchived"`
				DefaultBranchRef struct {
					Name   string `json:"name"`
					Target struct {
						OID string `json:"oid"`
					} `json:"target"`
				} `json:"defaultBranchRef"`
			} `json:"data"`
		}

		decode(t, call(t, s, http.MethodPost, "/graphql", nil, string(body)), &out)

		r0 := out.Data["r0"]
		if r1, ok := out.Data["r1"]; r0 == nil || !ok || r1 != nil {
			t.Fatalf("answer %+v; want r0 and a null r1", out.Data)
		}

		if r0.NameWithOwner != "acme/"+r.Name || r0.IsArchived != r.Archived || r0.DefaultBranchRef.Name != "main" {
			t.Errorf("repository %+v, want %+v", *r0, r)
		}

		return r0.DefaultBranchRef.Target.OID
	}

	if got := head(); got != r.Commit {
		t.Fatalf("commit %q, want %q", got, r.Commit)
	}

	if log := s.Log(); log[len(log)-1].Commits != 2 {
		t.Errorf("log entry %+v; want 2 commits asked for", log[len(log)-1])
	}

	s.Push(r.Name)

	pushed := s.Repos()[0].Commit
	if got := head(); got != pushed || got == r.Commit || len(got) != 40 {
		t.Errorf("commit after the push %q, listed %q, before %q", got, pushed, r.Commit)
	}

	for _, ref := range []string{r.Commit, pushed, "main"} {
		if a := get(t, s, "/repos/acme/"+r.Name+"/git/trees/"+ref); a.Status != http.StatusOK {
			t.Errorf("tree at %s: status %d", ref, a.Status)
		}

		if a := get(t, s, "/repos/acme/"+r.Name+"/contents/README.md?ref="+ref); a.Status != http.StatusOK {
			t.Errorf("file at %s: status %d", ref, a.Status)
		}
	}

	if a := get(t, s, "/repos/acme/"+s.Repos()[1].Name+"/git/trees/"+r.Commit); a.Status != http.StatusNotFound {
		t.Errorf("the old commit in another repository: status %d, want 404", a.Status)
	}
}

func TestLatencyAdvancesTheFakeClock(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	for range 4 {
		get(t, s, "/orgs/acme/repos")
	}

	if got, want := clock.Now(), startTime().Add(4*150*time.Millisecond); !got.Equal(want) {
		t.Fatalf("clock = %v, want %v", got, want)
	}

	if got := s.Log()[3].At; !got.Equal(startTime().Add(600 * time.Millisecond)) {
		t.Fatalf("log time = %v", got)
	}
}

// leaks reports whether any rendering of v contains secret.
func leaks(v any, secret string) bool {
	j, _ := json.Marshal(v)

	return bytes.Contains(j, []byte(secret)) || strings.Contains(fmt.Sprintf("%+v %#v", v, v), secret)
}

func TestAuthorizationRequiredAndNeverLogged(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0].Name
	noAuth := map[string]string{"Authorization": ""}

	for _, target := range []string{
		"/orgs/acme/repos",
		"/repos/acme/" + r + "/git/trees/main?recursive=1",
		"/repos/acme/" + r + "/contents/README.md",
		"/repos/acme/" + r + "/actions/permissions/workflow",
	} {
		if a := call(t, s, http.MethodGet, target, noAuth, ""); a.Status != http.StatusUnauthorized {
			t.Errorf("GET %s without Authorization = %d, want 401", target, a.Status)
		}
	}

	if a := call(t, s, http.MethodPost, "/graphql", noAuth, `{"query":"query { rateLimit { cost } }"}`); a.Status != http.StatusUnauthorized {
		t.Errorf("POST /graphql without Authorization = %d, want 401", a.Status)
	}

	get(t, s, "/orgs/acme/repos")

	log := s.Log()
	got := make([]bool, len(log))

	for i, e := range log {
		got[i] = e.TokenPresent
	}

	if diff := cmp.Diff([]bool{false, false, false, false, false, true}, got); diff != "" {
		t.Errorf("token presence in the log (-want +got):\n%s", diff)
	}

	for _, secret := range []string{bearerLine, strings.TrimPrefix(bearerLine, "Bearer ")} {
		if leaks(log, secret) {
			t.Fatal("the request log contains the token value")
		}
	}
}

// TestLeakCheckCatchesAToken is a negative control: the leak check must see a
// token placed in a log-like value.
func TestLeakCheckCatchesAToken(t *testing.T) {
	t.Parallel()

	broken := []struct{ Auth string }{{Auth: bearerLine}}
	if !leaks(broken, strings.TrimPrefix(bearerLine, "Bearer ")) {
		t.Fatal("leak check missed a token in the log")
	}
}

func TestUnknownOrMalformedInputIsRefused(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject = nil })
	r := s.Repos()[0].Name

	cases := []struct {
		method, target, body string
		want                 int
	}{
		{http.MethodGet, "/orgs/other/repos", "", 404},
		{http.MethodGet, "/orgs/acme/repos?per_page=x", "", 400},
		{http.MethodGet, "/orgs/acme/repos?page=-1", "", 400},
		{http.MethodGet, "/repos/acme/no-such-repo/git/trees/main", "", 404},
		{http.MethodGet, "/repos/acme/" + r + "/git/trees/0000000000000000000000000000000000000000", "", 404},
		{http.MethodGet, "/repos/acme/" + r + "/contents/no/such/file", "", 404},
		{http.MethodGet, "/repos/acme/" + r + "/contents/.github?ref=no-such-branch", "", 404},
		{http.MethodDelete, "/repos/acme/" + r + "/contents/README.md", "", 404},
		{http.MethodGet, "/user", "", 404},
		{http.MethodPost, "/graphql", "{", 400},
		{http.MethodPost, "/graphql", `{"query":"query { viewer { login } }"}`, 400},
		{http.MethodPost, "/graphql", `{"query":"` + strings.Repeat("x", 2<<20) + `"}`, 413},
	}

	for _, c := range cases {
		if a := call(t, s, c.method, c.target, nil, c.body); a.Status != c.want {
			t.Errorf("%s %.80s = %d, want %d", c.method, c.target, a.Status, c.want)
		}
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	clock := ghsim.NewClock(startTime())

	for name, mutate := range map[string]func(*ghsim.Config){
		"no clock":      func(c *ghsim.Config) { c.Clock = nil },
		"no org":        func(c *ghsim.Config) { c.Org = "" },
		"no repos":      func(c *ghsim.Config) { c.Repos = 0 },
		"min above max": func(c *ghsim.Config) { c.MinEntries = 30000 },
		"tiny trees":    func(c *ghsim.Config) { c.MinEntries = 1 },
		"no limit":      func(c *ghsim.Config) { c.PrimaryLimit = 0 },
		"percent":       func(c *ghsim.Config) { c.TruncatedPercent = 101 },
		"bad status":    func(c *ghsim.Config) { c.Inject = []ghsim.Injection{{At: 1, Status: 500, RetryAfter: 1}} },
		"bad resource": func(c *ghsim.Config) {
			c.Inject = []ghsim.Injection{{Resource: "x", At: 1, Status: 403, RetryAfter: 1}}
		},
		"bad cost": func(c *ghsim.Config) { c.ObjectsPerPoint = -1 },
	} {
		cfg := ghsim.Bench300(1, nil, clock)
		mutate(&cfg)

		if _, err := ghsim.New(cfg); err == nil {
			t.Errorf("%s: New accepted the configuration", name)
		}
	}
}

func TestFixtureFilesUseCataloguePaths(t *testing.T) {
	t.Parallel()

	files := fixtures(t)
	paths := map[string]bool{}

	for _, f := range files {
		if strings.Contains(f.Path, "dot-") || strings.Contains(f.Path, ".fixture.md") || strings.HasPrefix(f.Path, "/") {
			t.Errorf("path not mapped to its catalogue form: %q", f.Path)
		}

		paths[f.Path] = true
	}

	for _, p := range []string{".claude/settings.json", ".mcp.json", ".github/workflows/ci.yml", ".codex/config.toml"} {
		if !paths[p] {
			t.Errorf("catalogue path %q missing", p)
		}
	}
}

// script is a fixed request sequence over every endpoint, including a 304
// and the bench-org-300 secondary-limit answers.
func script(t *testing.T, s *ghsim.Server, clock *ghsim.Clock) []byte {
	t.Helper()

	var out bytes.Buffer

	dump := func(a answer) {
		keys := make([]string, 0, len(a.Header))
		for k := range a.Header {
			keys = append(keys, k)
		}

		slices.Sort(keys)
		fmt.Fprintf(&out, "%d\n", a.Status)

		for _, k := range keys {
			fmt.Fprintf(&out, "%s: %s\n", k, strings.Join(a.Header[k], ", "))
		}

		out.Write(a.Body)
		out.WriteString("\n--\n")
	}

	for _, p := range []string{"1", "2", "3"} {
		dump(get(t, s, "/orgs/acme/repos?type=all&per_page=100&page="+p))
	}

	for i, r := range s.Repos()[:25] {
		// Every tenth tree, and every truncated one, is fetched recursively;
		// the others only at the top level, to keep the dump small.
		target := "/repos/acme/" + r.Name + "/git/trees/main"
		if i%10 == 0 || r.Truncated {
			target += "?recursive=1"
		}

		tree := get(t, s, target)
		dump(tree)
		dump(call(t, s, http.MethodGet, target, map[string]string{"If-None-Match": tree.Header.Get("Etag")}, ""))
		dump(get(t, s, "/repos/acme/"+r.Name+"/contents/README.md"))
		dump(get(t, s, "/repos/acme/"+r.Name+"/actions/permissions/workflow"))

		q, _ := json.Marshal(map[string]string{"query": fmt.Sprintf(
			`query { rateLimit { cost remaining resetAt } r: repository(owner: "acme", name: %q) { a: object(expression: "main:.claude/settings.json") { ... on Blob { text } } } }`, r.Name)})
		dump(call(t, s, http.MethodPost, "/graphql", nil, string(q)))

		clock.Advance(time.Minute)
	}

	return out.Bytes()
}

func TestSameSeedServesByteIdenticalResponses(t *testing.T) {
	t.Parallel()

	a, ca := newSim(t, 7, nil)
	b, cb := newSim(t, 7, nil)

	first, second := script(t, a, ca), script(t, b, cb)
	if diff := cmp.Diff(string(first), string(second)); diff != "" {
		t.Fatalf("two runs with seed 7 differ (-first +second):\n%.2000s", diff)
	}

	if !bytes.Contains(first, []byte("\n403\n")) || !bytes.Contains(first, []byte("\n304\n")) {
		t.Fatal("the script did not exercise the 403 and 304 answers")
	}

	t.Logf("two runs with seed 7: %d identical bytes", len(first))
}

// TestDifferentSeedChangesResponses is a negative control: the determinism
// comparison must see a change of seed.
func TestDifferentSeedChangesResponses(t *testing.T) {
	t.Parallel()

	a, ca := newSim(t, 7, nil)
	b, cb := newSim(t, 8, nil)

	if bytes.Equal(script(t, a, ca), script(t, b, cb)) {
		t.Fatal("seeds 7 and 8 served identical responses")
	}
}
