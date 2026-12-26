// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ghsim_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/github/ghsim"
)

// rawAccept asks the contents endpoint for the bytes of a file.
func rawAccept() map[string]string {
	return map[string]string{"Accept": "application/vnd.github.raw+json"}
}

// quiet removes the injected secondary-limit answers.
func quiet(c *ghsim.Config) { c.Inject = nil }

// blobQuery asks for paths of repo in one query, as aliases b0, b1 and so on.
func blobQuery(t *testing.T, repo string, paths ...string) string {
	t.Helper()

	var q strings.Builder

	fmt.Fprintf(&q, "query { rateLimit { cost remaining resetAt } repository(owner: \"acme\", name: %q) {", repo)

	for i, p := range paths {
		fmt.Fprintf(&q, ` b%d: object(expression: "main:%s") { ... on Blob { byteSize isBinary isTruncated text } }`, i, p)
	}

	body, err := json.Marshal(map[string]string{"query": q.String() + " } }"})
	if err != nil {
		t.Fatalf("encode the query: %v", err)
	}

	return string(body)
}

type blobAnswer struct {
	Data struct {
		RateLimit struct {
			Cost      int `json:"cost"`
			Remaining int `json:"remaining"`
		} `json:"rateLimit"`
		Repository map[string]*struct {
			ByteSize    int     `json:"byteSize"`
			IsBinary    bool    `json:"isBinary"`
			IsTruncated bool    `json:"isTruncated"`
			Text        *string `json:"text"`
		} `json:"repository"`
	} `json:"data"`
}

// TestLinkRelations: every page names its neighbours, and a page past the
// end, however large its number, is empty and points back into the listing.
func TestLinkRelations(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, quiet)
	relation := regexp.MustCompile(`<([^>]+)>; rel="(\w+)"`)

	for _, tc := range []struct {
		query string
		repos int
		want  map[string]string
	}{
		{"per_page=100", 100, map[string]string{"next": "2", "last": "3"}},
		{"per_page=100&page=2", 100, map[string]string{"prev": "1", "next": "3", "last": "3", "first": "1"}},
		{"per_page=100&page=3", 100, map[string]string{"prev": "2", "first": "1"}},
		{"per_page=100&page=9", 0, map[string]string{"prev": "3", "first": "1"}},
		{"per_page=100&page=9223372036854775807", 0, map[string]string{"prev": "3", "first": "1"}},
	} {
		a := get(t, s, "/orgs/acme/repos?"+tc.query)

		var page []repoJSON
		decode(t, a, &page)

		got := map[string]string{}

		for _, m := range relation.FindAllStringSubmatch(a.Header.Get("Link"), -1) {
			u, err := url.Parse(m[1])
			if err != nil || u.Path != "/orgs/acme/repos" || u.Query().Get("per_page") != "100" {
				t.Fatalf("%s: rel %s has address %q (%v)", tc.query, m[2], m[1], err)
			}

			got[m[2]] = u.Query().Get("page")
		}

		if diff := cmp.Diff(tc.want, got); diff != "" || len(page) != tc.repos {
			t.Errorf("%s: %d repositories, want %d; relations (-want +got):\n%s", tc.query, len(page), tc.repos, diff)
		}
	}

	single, _ := newSim(t, 1, func(c *ghsim.Config) { c.Repos = 5 })
	if link := get(t, single, "/orgs/acme/repos").Header.Get("Link"); link != "" {
		t.Errorf("a listing of one page has Link %q, want none", link)
	}
}

// TestDirectoryContentsListing: a directory answers with its direct entries,
// the same as its non-recursive tree, and with at most 1,000 of them.
func TestDirectoryContentsListing(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, quiet)
	repo := "/repos/acme/" + s.Repos()[0].Name

	var root treeJSON
	decode(t, get(t, s, repo+"/git/trees/main"), &root)

	list := func(p string, hdr map[string]string) (out []treeEntry) {
		t.Helper()

		a := call(t, s, http.MethodGet, repo+"/contents"+p, hdr, "")
		if a.Status != http.StatusOK {
			t.Fatalf("contents%s = %d %s", p, a.Status, a.Body)
		}

		decode(t, a, &out)

		return out
	}

	kind := map[string]string{"blob": "file", "tree": "dir"}
	nested := 0

	check := func(dir string, want []treeEntry, got []treeEntry) {
		t.Helper()

		for i := range want {
			want[i].Path, want[i].Type = dir+want[i].Path, kind[want[i].Type]
		}

		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("listing of %q (-tree +contents):\n%.2000s", dir, diff)
		}
	}

	for _, e := range root.Tree {
		if e.Type != "tree" || e.Path == "filler" {
			continue
		}

		var sub treeJSON
		decode(t, get(t, s, repo+"/git/trees/"+e.SHA), &sub)
		check(e.Path+"/", sub.Tree, list("/"+e.Path+"?ref=main", rawAccept()))

		nested++
	}

	check("", root.Tree, list("", nil))

	if nested == 0 {
		t.Error("no directory was compared")
	}

	if got := len(list("/filler", nil)); got != 1000 {
		t.Errorf("a directory of more than 1,000 files lists %d, want 1000", got)
	}

	if a := get(t, s, repo+"/contents/filler?ref=no-such-branch"); a.Status != http.StatusNotFound {
		t.Errorf("a directory at an unknown reference = %d, want 404", a.Status)
	}
}

// TestGraphQLIsNeverConditional: only GET answers carry an ETag, so a query
// is answered in full and charged whatever validator the client sends.
func TestGraphQLIsNeverConditional(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, quiet)

	for i := range 2 {
		a := call(t, s, http.MethodPost, "/graphql", map[string]string{"If-None-Match": "*"}, blobQuery(t, s.Repos()[0].Name, "README.md"))
		if a.Status != http.StatusOK || a.Header.Get("Etag") != "" || a.Header.Get("X-Ratelimit-Used") != strconv.Itoa(i+1) {
			t.Errorf("query %d: status %d, etag %q, used %q", i+1, a.Status, a.Header.Get("Etag"), a.Header.Get("X-Ratelimit-Used"))
		}
	}
}

// TestUsedCountsChargedRequestsOnly: x-ratelimit-used is on every answer of
// an authenticated request, and a 304 or a refusal does not raise it.
func TestUsedCountsChargedRequestsOnly(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, func(c *ghsim.Config) {
		c.PrimaryLimit = 2
		c.Inject = []ghsim.Injection{{At: 3, Status: http.StatusForbidden, RetryAfter: 30}}
	})

	etag := ""

	for i, want := range []struct {
		status          int
		used, remaining string
	}{{200, "1", "1"}, {304, "1", "1"}, {403, "1", "1"}, {200, "2", "0"}, {403, "2", "0"}} {
		hdr := map[string]string{}
		if want.status == http.StatusNotModified {
			hdr["If-None-Match"] = etag
		}

		a := call(t, s, http.MethodGet, "/orgs/acme/repos", hdr, "")
		if used, left := a.Header.Get("X-Ratelimit-Used"), a.Header.Get("X-Ratelimit-Remaining"); a.Status != want.status || used != want.used || left != want.remaining {
			t.Errorf("request %d: status %d, used %q, remaining %q; want %+v", i+1, a.Status, used, left, want)
		}

		if a.Status == http.StatusOK {
			etag = a.Header.Get("Etag")
		}

		if a.Header.Get("Retry-After") != "" {
			clock.Advance(30 * time.Second)
		}
	}
}

// TestBinaryAndLargeBlobs: a binary blob has no text, one above 512 KiB has
// only its first part, both say so, and the raw contents are the whole file.
func TestBinaryAndLargeBlobs(t *testing.T) {
	t.Parallel()

	const limit = 512 << 10

	files := map[string][]byte{
		"a.bin":    []byte("\x7fELF\x00\x01"),
		"exact.md": bytes.Repeat([]byte("x"), limit),
		"large.md": append([]byte("x"), bytes.Repeat([]byte("é"), limit/2)...), // the cut falls inside a character
	}

	s, _ := newSim(t, 1, func(c *ghsim.Config) {
		c.Inject, c.Files, c.Repos, c.MaxEntries = nil, nil, 30, 60
		for p, content := range files {
			c.Files = append(c.Files, ghsim.File{Path: p, Content: content})
		}
	})

	has := func(r ghsim.Repo, p string) bool {
		return get(t, s, "/repos/acme/"+r.Name+"/contents/"+p).Status == http.StatusOK
	}
	r := repoByName(t, s, func(r ghsim.Repo) bool { return has(r, "a.bin") && has(r, "exact.md") && has(r, "large.md") })

	var ans blobAnswer
	decode(t, call(t, s, http.MethodPost, "/graphql", nil, blobQuery(t, r.Name, "a.bin", "exact.md", "large.md")), &ans)

	bin, exact, large := ans.Data.Repository["b0"], ans.Data.Repository["b1"], ans.Data.Repository["b2"]
	if bin == nil || !bin.IsBinary || bin.IsTruncated || bin.Text != nil || bin.ByteSize != len(files["a.bin"]) {
		t.Errorf("binary blob: %+v", bin)
	}

	if exact == nil || exact.IsBinary || exact.IsTruncated || exact.Text == nil || *exact.Text != string(files["exact.md"]) {
		t.Error("a blob of 512 KiB is not answered in full")
	}

	if large == nil || large.IsBinary || !large.IsTruncated || large.Text == nil || large.ByteSize != limit+1 {
		t.Fatal("a blob above 512 KiB is not marked as truncated with a partial text")
	}

	if text := *large.Text; len(text) != limit-1 || !utf8.ValidString(text) || !strings.HasPrefix(string(files["large.md"]), text) {
		t.Errorf("partial text has %d bytes, valid UTF-8 %v; want the first %d bytes of the file", len(text), utf8.ValidString(text), limit-1)
	}

	for p, want := range files {
		if a := call(t, s, http.MethodGet, "/repos/acme/"+r.Name+"/contents/"+p, rawAccept(), ""); !bytes.Equal(a.Body, want) {
			t.Errorf("raw %s: %d with %d bytes, want %d", p, a.Status, len(a.Body), len(want))
		}
	}
}

// TestGraphQLCost: a query costs 1 point unless the configuration sets how
// many objects a point pays for; body, headers and log agree, and a query
// that costs more than what remains leaves 0.
func TestGraphQLCost(t *testing.T) {
	t.Parallel()

	paths := slices.Repeat([]string{"README.md"}, 25)

	for _, tc := range []struct{ perPoint, limit, cost, remaining int }{
		{0, 5000, 1, 4999}, {25, 5000, 1, 4999}, {10, 5000, 3, 4997}, {1, 5000, 25, 4975}, {10, 2, 3, 0},
	} {
		s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject, c.ObjectsPerPoint, c.PrimaryLimit = nil, tc.perPoint, tc.limit })

		var ans blobAnswer

		a := call(t, s, http.MethodPost, "/graphql", nil, blobQuery(t, s.Repos()[0].Name, paths...))
		decode(t, a, &ans)

		rl, log := ans.Data.RateLimit, s.Log()
		if rl.Cost != tc.cost || rl.Remaining != tc.remaining || a.Header.Get("X-Ratelimit-Remaining") != strconv.Itoa(tc.remaining) || log[0].Remaining != tc.remaining {
			t.Errorf("%+v: cost %d, remaining %d, header %q, log %d", tc, rl.Cost, rl.Remaining, a.Header.Get("X-Ratelimit-Remaining"), log[0].Remaining)
		}
	}
}

// TestInjectionOnOneResource: an injection that names a resource counts the
// requests of that resource only and refuses no other.
func TestInjectionOnOneResource(t *testing.T) {
	t.Parallel()

	s, clock := newSim(t, 1, func(c *ghsim.Config) {
		c.Inject = []ghsim.Injection{{Resource: "graphql", At: 2, Status: http.StatusForbidden, RetryAfter: 30}}
	})
	query := blobQuery(t, s.Repos()[0].Name, "README.md")

	for i, want := range []struct {
		graphql bool
		status  int
	}{{false, 200}, {false, 200}, {true, 200}, {true, 403}, {false, 200}, {true, 403}} {
		a := answer{}
		if want.graphql {
			a = call(t, s, http.MethodPost, "/graphql", nil, query)
		} else {
			a = get(t, s, "/orgs/acme/repos")
		}

		if a.Status != want.status || (a.Header.Get("Retry-After") != "") != (want.status == http.StatusForbidden) {
			t.Errorf("request %d: status %d, retry-after %q; want %+v", i+1, a.Status, a.Header.Get("Retry-After"), want)
		}
	}

	clock.Advance(30 * time.Second)

	if a := call(t, s, http.MethodPost, "/graphql", nil, query); a.Status != http.StatusOK {
		t.Errorf("after retry-after = %d, want 200", a.Status)
	}
}

// TestTruncatedListIsAPartOfTheWhole: a truncated recursive list is the
// start of the whole one. Over the organisation some lists hold nested
// entries and some miss a configuration directory, so that neither "the top
// level only" nor "everything that matters" is a safe reading.
func TestTruncatedListIsAPartOfTheWhole(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject, c.MaxEntries = nil, 1000 })
	whole, _ := newSim(t, 1, func(c *ghsim.Config) { c.Inject, c.MaxEntries, c.TruncatedPercent = nil, 1000, 0 })
	truncated, nested, missing := 0, 0, 0

	for _, r := range s.Repos() {
		if !r.Truncated {
			continue
		}

		truncated++

		var part, full treeJSON

		target := "/repos/acme/" + r.Name + "/git/trees/main?recursive=1"
		decode(t, get(t, s, target), &part)
		decode(t, get(t, whole, target), &full)

		n := len(part.Tree)
		if !part.Truncated || full.Truncated || part.SHA != full.SHA || n == 0 || n >= len(full.Tree) || !slices.Equal(part.Tree, full.Tree[:n]) {
			t.Errorf("%s: %d of %d entries, truncated %v, are not the start of the whole list", r.Name, n, len(full.Tree), part.Truncated)

			continue
		}

		if slices.ContainsFunc(part.Tree, func(e treeEntry) bool { return strings.Contains(e.Path, "/") }) {
			nested++
		}

		if slices.ContainsFunc(full.Tree[n:], func(e treeEntry) bool { return e.Type == "tree" && strings.HasPrefix(e.Path, ".") }) {
			missing++
		}
	}

	if truncated != 30 || nested == 0 || missing == 0 {
		t.Errorf("%d truncated lists, %d with nested entries, %d without a configuration directory; want 30 and some of each", truncated, nested, missing)
	}
}

// TestRoundTripBodies: a request without a body is answered like one with an
// empty body, and a body that cannot be read is an error, not a short query.
func TestRoundTripBodies(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, quiet)
	send := func(body io.ReadCloser) (*http.Response, error) {
		return s.RoundTrip(&http.Request{
			Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "api.github.test", Path: "/graphql"},
			Header: http.Header{"Authorization": {bearerLine}}, Body: body,
		})
	}

	res, err := send(nil)
	if err != nil {
		t.Fatalf("no body: %v", err)
	}

	_ = res.Body.Close()

	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("no body: status %d, want 400", res.StatusCode)
	}

	broken := errors.New("broken body")
	if res, err := send(io.NopCloser(iotest.ErrReader(broken))); !errors.Is(err, broken) {
		if err == nil {
			_ = res.Body.Close()
		}

		t.Errorf("unreadable body: err = %v, want the read error", err)
	}

	if n := len(s.Log()); n != 1 {
		t.Errorf("%d requests logged, want only the one that was sent", n)
	}
}

// TestConcurrentClients: 8 clients on every endpoint get the answers one
// client gets, and the log and the budget account for each request once.
func TestConcurrentClients(t *testing.T) {
	t.Parallel()

	small := func(c *ghsim.Config) { c.Inject, c.MaxEntries = nil, 200 }
	s, _ := newSim(t, 1, small)
	alone, _ := newSim(t, 1, small)

	type request struct{ method, target, body string }

	var reqs []request

	for _, r := range s.Repos()[:12] {
		reqs = append(reqs,
			request{http.MethodGet, "/repos/acme/" + r.Name + "/git/trees/main?recursive=1", ""},
			request{http.MethodGet, "/repos/acme/" + r.Name + "/contents/README.md", ""},
			request{http.MethodGet, "/repos/acme/" + r.Name + "/actions/permissions/workflow", ""},
			// Without rateLimit: the remaining count depends on the order.
			request{http.MethodPost, "/graphql", strings.Replace(blobQuery(t, r.Name, "README.md"), "rateLimit { cost remaining resetAt }", "", 1)})
	}

	want := make([][]byte, len(reqs))
	for i, r := range reqs {
		want[i] = call(t, alone, r.method, r.target, nil, r.body).Body
	}

	const clients = 8

	var wg sync.WaitGroup
	for c := range clients {
		wg.Go(func() {
			for i := range reqs {
				k := (i + c*5) % len(reqs)

				req := httptest.NewRequestWithContext(t.Context(), reqs[k].method, "http://api.github.test"+reqs[k].target, strings.NewReader(reqs[k].body))
				req.Header.Set("Authorization", bearerLine)

				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want[k]) {
					t.Errorf("client %d, %s: status %d or another body than for one client", c, reqs[k].target, rec.Code)
				}
			}
		})
	}
	wg.Wait()

	log, left := s.Log(), map[string]int{"core": 5000, "graphql": 5000}
	for i, e := range log {
		if e.Seq != i+1 || e.RemainingBefore != left[e.Resource] || e.Remaining != e.RemainingBefore-1 {
			t.Fatalf("log line %d does not follow the one before: %+v", i+1, e)
		}

		left[e.Resource]--
	}

	if len(log) != clients*len(reqs) {
		t.Errorf("%d requests logged, want %d", len(log), clients*len(reqs))
	}
}

// TestGeneratedRequestsAreAnswered sends 20,000 requests put together from
// parts of valid and broken ones. Each gets one of the known statuses, a
// body that parses and a rate limit that adds up; none panics.
func TestGeneratedRequestsAreAnswered(t *testing.T) {
	t.Parallel()

	s, _ := newSim(t, 1, func(c *ghsim.Config) {
		c.MaxEntries, c.ObjectsPerPoint = 80, 2
		c.Inject = []ghsim.Injection{{At: 50, Status: http.StatusTooManyRequests, RetryAfter: 1}}
	})
	name := s.Repos()[0].Name
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed gives the same requests on every run; nothing here is a secret.
	join := func(most int, parts ...string) string {
		var b strings.Builder
		for range rng.IntN(most + 1) {
			b.WriteString(parts[rng.IntN(len(parts))])
		}

		return b.String()
	}
	statuses := map[int]int{}

	for i := range 20000 {
		r := &http.Request{
			Method: []string{"GET", "GET", "GET", "HEAD", "POST", ""}[rng.IntN(6)],
			URL: &url.URL{
				Path: []string{"/orgs/acme/repos", "/repos/acme/" + name, "/repos/acme", "", "/"}[rng.IntN(5)] +
					join(5, "/", "/git/trees", "/main", "/contents", "/README.md", "/filler", "/actions/permissions", "/workflow", "/..", "\x00", "é"),
				RawQuery: join(4, "page=", "&", "per_page=", "0", "page=9223372036854775807", "-1", "2", "ref=main", "recursive=1", "%", "%zz", ";"),
			},
			Header: http.Header{"Authorization": {bearerLine}, "Accept": {join(1, "raw")}, "If-None-Match": {join(1, "*", `"x"`)}},
			Body:   http.NoBody,
		}

		if rng.IntN(3) == 0 {
			query := join(8, "query", " { ", " } ", "a: ", "rateLimit", `repository(owner: "acme", name: "`+name+`")`, `repository(owner: "", name: "")`,
				`object(expression: "main:README.md")`, `object(expression: "")`, `object(expression: "main:filler")`, `"`, `\`, "\x00", "\xff")

			body, err := json.Marshal(map[string]string{"query": query})
			if err != nil {
				t.Fatalf("encode the query: %v", err)
			}

			r.Method, r.URL.Path, r.Body = http.MethodPost, "/graphql", io.NopCloser(bytes.NewReader(body[:len(body)-rng.IntN(2)]))
		}

		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		statuses[rec.Code]++

		used, err1 := strconv.Atoi(rec.Header().Get("X-Ratelimit-Used"))
		left, err2 := strconv.Atoi(rec.Header().Get("X-Ratelimit-Remaining"))
		known := slices.Contains([]int{200, 400, 403, 404, 429}, rec.Code)
		raw := strings.HasPrefix(rec.Header().Get("Content-Type"), "application/vnd.github.raw")

		if !known || err1 != nil || err2 != nil || used < 0 || left < 0 || used+left != 5000 || (!raw && !json.Valid(rec.Body.Bytes())) {
			t.Fatalf("request %d, %s %q: status %d, used %d, remaining %d, body %.200q", i+1, r.Method, r.URL, rec.Code, used, left, rec.Body)
		}
	}

	for _, code := range []int{200, 400, 403, 404, 429} {
		if statuses[code] == 0 {
			t.Errorf("no generated request was answered %d: %v", code, statuses)
		}
	}
}
