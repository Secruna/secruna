// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ghsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Limits of the simulator's inputs.
const (
	maxGraphQLBody    = 1 << 20
	maxGraphQLObjects = 100
	maxBlobText       = 512 << 10
	maxListing        = 1000 // entries of a directory listing
	maxTrees          = 8    // trees kept in memory; a client has 4 repositories in flight
	window            = time.Hour
)

// Clock is the fake clock the simulator reads and advances; tests share it
// with the client under test, so no real time passes.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock that stands at start until advanced.
func NewClock(start time.Time) *Clock { return &Clock{now: start} }

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

// File is a file planted at a catalogue path of the generated repositories.
type File struct {
	Path    string
	Content []byte
}

// Injection answers authenticated request number At (1-based; requests
// refused for a missing Authorization header do not count) with
// a secondary-limit Status (403 or 429) and retry-after RetryAfter seconds;
// requests before the retry-after has passed get the same answer. With a
// Resource, only the requests of that resource are counted and refused.
type Injection struct {
	Resource   string // core or graphql; empty for both
	At         int
	Status     int
	RetryAfter int
}

// Config describes a simulated organisation; Bench300 gives the defaults.
type Config struct {
	Org                string
	Seed               uint64
	Repos              int
	MinEntries         int // tree entries of the smallest repository
	MaxEntries         int // tree entries of the largest repository
	TruncatedPercent   int // share of repositories whose recursive tree is truncated
	ArchivedPercent    int
	ForkPercent        int
	Latency            time.Duration // added to the clock before every answer
	PrimaryLimit       int           // requests per hour, per resource (core, graphql)
	ObjectsPerPoint    int           // objects of a GraphQL query one point pays for; 0: a query costs 1
	Inject             []Injection
	Files              []File // catalogue files, planted by seed
	Clock              *Clock
	DenyAdministration bool // answer the workflow-permissions endpoint with 403
}

// Bench300 returns the bench-org-300 configuration: 300 repositories of acme,
// 50 to 20,000 tree entries, 10% truncated, 5,000 requests per hour, 150 ms
// latency and two injected 403 secondary-limit answers.
func Bench300(seed uint64, files []File, clock *Clock) Config {
	return Config{
		Org: "acme", Seed: seed, Repos: 300, MinEntries: 50, MaxEntries: 20000,
		TruncatedPercent: 10, ArchivedPercent: 5, ForkPercent: 5,
		Latency: 150 * time.Millisecond, PrimaryLimit: 5000,
		Inject: []Injection{
			{At: 100, Status: http.StatusForbidden, RetryAfter: 60},
			{At: 400, Status: http.StatusForbidden, RetryAfter: 60},
		},
		Files: files, Clock: clock,
	}
}

// Repo describes one generated repository.
type Repo struct {
	Name      string
	Commit    string // commit id of the default branch, main
	Private   bool
	Archived  bool
	Fork      bool
	Truncated bool
	Entries   int // entries of the full recursive tree, directories included
}

// Entry is one line of the request log. It records whether an
// Authorization header was present, never its value.
type Entry struct {
	Seq             int
	At              time.Time
	Method          string
	Path            string
	Query           string // without access_token
	TokenPresent    bool
	Status          int
	Resource        string // core or graphql; empty when refused for authentication
	Commits         int    // repositories whose default branch the GraphQL query asks for
	RemainingBefore int    // primary-limit remaining when the request arrived
	Remaining       int
}

type bucket struct {
	remaining int
	reset     time.Time
	seq       int       // authenticated requests of the resource
	blocked   time.Time // end of the secondary limit
	status    int       // answer until then
}

// injectKey is a request number, of one resource or, when empty, of both.
type injectKey struct {
	resource string
	at       int
}

// Server is the simulator; it is an http.Handler and safe for concurrent use.
type Server struct {
	cfg     Config
	repos   []*repo
	byName  map[string]*repo
	past    map[string]*repo // by a commit that a push replaced
	inject  map[injectKey]Injection
	reRepo  *regexp.Regexp
	reObj   *regexp.Regexp
	mu      sync.Mutex
	seq     int
	authSeq int // authenticated requests, the numbering of an Injection for both resources
	log     []Entry
	buckets map[string]*bucket
	trees   []cachedTree // most recently used first, at most maxTrees
}

type cachedTree struct {
	rp    *repo
	nodes []node
}

// treeOf returns the tree of rp from the cache, or builds it and drops the
// tree that was not used for the longest time.
func (s *Server) treeOf(rp *repo) []node {
	var t cachedTree

	if i := slices.IndexFunc(s.trees, func(c cachedTree) bool { return c.rp == rp }); i >= 0 {
		t = s.trees[i]
		s.trees = slices.Delete(s.trees, i, i+1)
	} else {
		t = cachedTree{rp, rp.tree(s.cfg.Seed)}
		s.trees = s.trees[:min(len(s.trees), maxTrees-1)]
	}

	s.trees = slices.Insert(s.trees, 0, t)

	return t.nodes
}

// New validates cfg and generates the organisation.
func New(cfg Config) (*Server, error) {
	pct := func(p int) bool { return p >= 0 && p <= 100 }

	switch {
	case cfg.Clock == nil || cfg.Org == "":
		return nil, errors.New("ghsim: clock and organisation are required")
	case cfg.Repos < 1 || cfg.Repos > 10000:
		return nil, errors.New("ghsim: repositories must be 1 to 10000")
	case cfg.MinEntries < 10 || cfg.MaxEntries < cfg.MinEntries || cfg.MaxEntries > 100000:
		return nil, errors.New("ghsim: tree entries must be 10 <= min <= max <= 100000")
	case !pct(cfg.TruncatedPercent) || !pct(cfg.ArchivedPercent) || !pct(cfg.ForkPercent):
		return nil, errors.New("ghsim: percentages must be 0 to 100")
	case cfg.PrimaryLimit < 1 || cfg.Latency < 0 || cfg.ObjectsPerPoint < 0:
		return nil, errors.New("ghsim: primary limit must be positive, latency and objects per point not negative")
	}

	s := &Server{
		cfg: cfg, byName: map[string]*repo{}, past: map[string]*repo{}, inject: map[injectKey]Injection{},
		reRepo: regexp.MustCompile(`(?:(\w+)\s*:\s*)?repository\s*\(\s*owner\s*:\s*"([^"\\]*)"\s*,\s*name\s*:\s*"([^"\\]*)"\s*\)`),
		reObj:  regexp.MustCompile(`(?:(\w+)\s*:\s*)?object\s*\(\s*expression\s*:\s*"([^"\\]*)"\s*\)`),
	}

	for _, in := range cfg.Inject {
		if in.At < 1 || in.RetryAfter < 1 || (in.Status != http.StatusForbidden && in.Status != http.StatusTooManyRequests) {
			return nil, errors.New("ghsim: an injection needs At >= 1, RetryAfter >= 1 and status 403 or 429")
		}

		if in.Resource != "" && in.Resource != "core" && in.Resource != "graphql" {
			return nil, errors.New("ghsim: the resource of an injection is core, graphql or empty")
		}

		s.inject[injectKey{in.Resource, in.At}] = in
	}

	reset := cfg.Clock.Now().Add(window)
	s.buckets = map[string]*bucket{
		"core":    {remaining: cfg.PrimaryLimit, reset: reset},
		"graphql": {remaining: cfg.PrimaryLimit, reset: reset},
	}

	s.repos = generate(cfg)
	for _, r := range s.repos {
		s.byName[r.Name] = r
	}

	return s, nil
}

// Push gives the default branch of the repository name a new commit with the
// same tree. The commits before it can still be read.
func (s *Server) Push(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if rp, ok := s.byName[name]; ok {
		s.past[rp.Commit] = rp
		rp.Commit = sha40(s.cfg.Seed, rp.Name, "push", rp.Commit)
	}
}

// names reports whether ref is the default branch of rp or one of its
// commits.
func (s *Server) names(rp *repo, ref string) bool {
	return ref == "main" || ref == "HEAD" || ref == rp.Commit || s.past[ref] == rp
}

// Repos returns the generated repositories in listing order.
func (s *Server) Repos() []Repo {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Repo, len(s.repos))
	for i, r := range s.repos {
		out[i] = r.Repo
	}

	return out
}

// Log returns a copy of the request log.
func (s *Server) Log() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Entry(nil), s.log...)
}

// RoundTrip answers a request in process, so that a client whose transport
// is the server reaches it without a socket.
func (s *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.Host, in.Body = r.URL.Host, http.NoBody

	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()

		if err != nil {
			return nil, fmt.Errorf("ghsim: read the request body: %w", err)
		}

		in.Body = io.NopCloser(bytes.NewReader(body))
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, in)
	return rec.Result(), nil
}

// reply is an answer before it is written.
type reply struct {
	status int
	header http.Header
	body   []byte
}

func jsonReply(status int, v any) reply {
	b, err := json.Marshal(v)
	if err != nil {
		return reply{status: http.StatusInternalServerError, header: http.Header{}}
	}

	h := http.Header{}
	h.Set("Content-Type", "application/json; charset=utf-8")

	return reply{status: status, header: h, body: b}
}

func message(status int, msg string) reply {
	return jsonReply(status, map[string]string{"message": msg})
}

// ServeHTTP answers one request: latency, authentication, secondary and
// primary limits, routing, ETag, headers and the log line, in that order.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cfg.Clock.Advance(s.cfg.Latency)
	now := s.cfg.Clock.Now()
	s.seq++

	q := r.URL.Query()
	q.Del("access_token")

	e := Entry{
		Seq: s.seq, At: now, Method: r.Method, Path: r.URL.Path, Query: q.Encode(),
		TokenPresent: r.Header.Get("Authorization") != "",
	}

	res := s.serve(r, now, &e)
	e.Status = res.status
	s.log = append(s.log, e)

	res.header.Set("Date", now.UTC().Format(http.TimeFormat))

	for k, v := range res.header {
		w.Header()[k] = v
	}

	w.WriteHeader(res.status)
	_, _ = w.Write(res.body)
}

func (s *Server) serve(r *http.Request, now time.Time, e *Entry) reply {
	if !e.TokenPresent {
		return message(http.StatusUnauthorized, "Requires authentication")
	}

	e.Resource = "core"
	if r.URL.Path == "/graphql" || r.URL.Path == "/api/graphql" {
		e.Resource = "graphql"
	}

	b := s.buckets[e.Resource]
	for !now.Before(b.reset) {
		b.remaining, b.reset = s.cfg.PrimaryLimit, b.reset.Add(window)
	}

	e.RemainingBefore = b.remaining

	var res reply

	s.authSeq++
	b.seq++

	if in, ok := s.inject[injectKey{"", s.authSeq}]; ok {
		for _, each := range s.buckets {
			each.block(now, in)
		}
	}

	if in, ok := s.inject[injectKey{e.Resource, b.seq}]; ok {
		b.block(now, in)
	}

	switch {
	case now.Before(b.blocked):
		res = message(b.status, "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.")
		res.header.Set("Retry-After", strconv.FormatInt(int64((b.blocked.Sub(now)+time.Second-1)/time.Second), 10))
	case b.remaining == 0:
		res = message(http.StatusForbidden, "API rate limit exceeded")
	default:
		b.remaining--
		res = s.route(r, b, e)

		if res.status == http.StatusOK && r.Method == http.MethodGet {
			sum := sha256.Sum256(res.body)
			etag := `"` + hex.EncodeToString(sum[:16]) + `"`
			res.header.Set("ETag", etag)

			if r.Header.Get("If-None-Match") == etag {
				b.remaining++
				res = reply{status: http.StatusNotModified, header: http.Header{"Etag": {etag}}}
			}
		}
	}

	// used is limit less remaining on every answer: a 304 and a refusal are
	// not charged, so they repeat the count of the answer before.
	e.Remaining = b.remaining
	res.header.Set("X-RateLimit-Limit", strconv.Itoa(s.cfg.PrimaryLimit))
	res.header.Set("X-RateLimit-Remaining", strconv.Itoa(b.remaining))
	res.header.Set("X-RateLimit-Reset", strconv.FormatInt(b.reset.Unix(), 10))
	res.header.Set("X-RateLimit-Used", strconv.Itoa(s.cfg.PrimaryLimit-b.remaining))
	res.header.Set("X-RateLimit-Resource", e.Resource)

	return res
}

// block refuses the requests of b from now until the retry-after of in.
func (b *bucket) block(now time.Time, in Injection) {
	b.blocked, b.status = now.Add(time.Duration(in.RetryAfter)*time.Second), in.Status
}

// route dispatches an admitted request; b is its primary-limit bucket and e
// its log line.
func (s *Server) route(r *http.Request, b *bucket, e *Entry) reply {
	if r.URL.Path == "/graphql" || r.URL.Path == "/api/graphql" {
		if r.Method != http.MethodPost {
			return message(http.StatusNotFound, "Not Found")
		}

		return s.graphql(r, b, e)
	}

	notFound := message(http.StatusNotFound, "Not Found")

	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.Method != http.MethodGet || len(p) < 3 || p[1] != s.cfg.Org {
		return notFound
	}

	res, perm := notFound, "contents=read"
	rp, known := s.byName[p[2]]

	switch {
	case p[0] == "orgs" && len(p) == 3 && p[2] == "repos":
		res, perm = s.list(r), "metadata=read"
	case p[0] != "repos" || len(p) < 4 || !known:
		return notFound
	case len(p) == 6 && p[3] == "git" && p[4] == "trees":
		res = s.tree(r, rp, p[5])
	case p[3] == "contents":
		res = s.contents(r, rp, strings.Join(p[4:], "/"))
	case len(p) == 6 && p[3] == "actions" && p[4] == "permissions" && p[5] == "workflow":
		res, perm = jsonReply(http.StatusOK, map[string]any{
			"default_workflow_permissions":     [2]string{"read", "write"}[rnd(s.cfg.Seed, "workflow", rp.Name)%2],
			"can_approve_pull_request_reviews": rnd(s.cfg.Seed, "approve", rp.Name)%2 == 0,
		}), "administration=read"
		if s.cfg.DenyAdministration {
			res = message(http.StatusForbidden, "Resource not accessible by personal access token")
		}
	default:
		return notFound
	}

	res.header.Set("X-Accepted-GitHub-Permissions", perm)

	return res
}

type ownerJSON struct {
	Login string `json:"login"`
}

type repoJSON struct {
	ID            int       `json:"id"`
	Name          string    `json:"name"`
	FullName      string    `json:"full_name"`
	Owner         ownerJSON `json:"owner"`
	Private       bool      `json:"private"`
	Visibility    string    `json:"visibility"`
	Fork          bool      `json:"fork"`
	Archived      bool      `json:"archived"`
	DefaultBranch string    `json:"default_branch"`
}

func visibility(rp *repo) string {
	if rp.Private {
		return "private"
	}

	return "public"
}

// list answers GET /orgs/{org}/repos with per_page (default 30, at most 100),
// page and a Link header.
func (s *Server) list(r *http.Request) reply {
	q := r.URL.Query()
	num := func(k string, def int) int {
		if q.Get(k) == "" {
			return def
		}

		n, err := strconv.Atoi(q.Get(k))
		if err != nil || n < 1 {
			return -1
		}

		return n
	}

	per, page := min(num("per_page", 30), 100), num("page", 1)
	if per < 1 || page < 1 {
		return message(http.StatusBadRequest, "Invalid pagination parameter")
	}

	out := []repoJSON{}
	last := max(1, (len(s.repos)+per-1)/per)
	page = min(page, last+1) // every page past the end is empty

	for i := (page - 1) * per; i < min(page*per, len(s.repos)); i++ {
		rp := s.repos[i]
		out = append(out, repoJSON{
			ID: i + 1, Name: rp.Name, FullName: s.cfg.Org + "/" + rp.Name, Owner: ownerJSON{s.cfg.Org},
			Private: rp.Private, Visibility: visibility(rp), Fork: rp.Fork, Archived: rp.Archived, DefaultBranch: "main",
		})
	}

	res := jsonReply(http.StatusOK, out)
	link := func(p int, rel string) string {
		q.Set("page", strconv.Itoa(p))

		return fmt.Sprintf(`<%s%s?%s>; rel=%q`, base(r), r.URL.Path, q.Encode(), rel)
	}

	var rels []string

	if page > 1 {
		rels = append(rels, link(page-1, "prev"))
	}

	if page < last {
		rels = append(rels, link(page+1, "next"), link(last, "last"))
	}

	if page > 1 {
		rels = append(rels, link(1, "first"))
	}

	if len(rels) > 0 {
		res.header.Set("Link", strings.Join(rels, ", "))
	}

	return res
}

func base(r *http.Request) string {
	if r.TLS != nil {
		return "https://" + r.Host
	}

	return "http://" + r.Host
}

// resolve returns the directory a tree reference names: main, HEAD, a commit
// or a tree SHA of r; ok is false when the reference is unknown.
func (s *Server) resolve(rp *repo, nodes []node, ref string) (dir, sha string, ok bool) {
	if s.names(rp, ref) || ref == sha40(s.cfg.Seed, rp.Name, "tree", "") {
		return "", sha40(s.cfg.Seed, rp.Name, "tree", ""), true
	}

	for _, n := range nodes {
		if n.dir && n.sha == ref {
			return n.path, n.sha, true
		}
	}

	return "", "", false
}

type entryJSON struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int   `json:"size,omitempty"`
}

// tree answers GET /repos/{o}/{r}/git/trees/{ref}[?recursive=1]. The
// recursive root tree of a truncated repository is the start of the whole
// list, with truncated: true; the subtree SHAs of the non-recursive root tree
// reach the rest.
func (s *Server) tree(r *http.Request, rp *repo, ref string) reply {
	nodes := s.treeOf(rp)

	dir, sha, ok := s.resolve(rp, nodes, ref)
	if !ok {
		return message(http.StatusNotFound, "Not Found")
	}

	recursive := r.URL.Query().Get("recursive") != ""
	truncated := recursive && dir == "" && rp.Truncated
	prefix := ""

	if truncated {
		nodes = nodes[:s.cut(rp, nodes)]
	}

	if dir != "" {
		prefix = dir + "/"
	}

	out := []entryJSON{}

	for _, n := range nodes {
		rel, ok := strings.CutPrefix(n.path, prefix)
		if !ok || (!recursive && strings.Contains(rel, "/")) {
			continue
		}

		e := entryJSON{Path: rel, Mode: "040000", Type: "tree", SHA: n.sha}
		if !n.dir {
			size := len(n.content)
			e.Mode, e.Type, e.Size = "100644", "blob", &size
		}

		out = append(out, e)
	}

	return jsonReply(http.StatusOK, map[string]any{
		"sha": sha, "url": base(r) + "/repos/" + s.cfg.Org + "/" + rp.Name + "/git/trees/" + sha,
		"tree": out, "truncated": truncated,
	})
}

// cut returns how many entries the truncated list of rp has: at least one
// and not all. By seed, the cut falls among the entries before the filler
// directory, where most catalogue files are, or anywhere in the list.
func (s *Server) cut(rp *repo, nodes []node) int {
	end := len(nodes)

	if rnd(s.cfg.Seed, "cut-early", rp.Name)%2 == 0 {
		if i := slices.IndexFunc(nodes, func(n node) bool { return n.path == fillerDir }); i > 1 {
			end = i
		}
	}

	return 1 + below(rnd(s.cfg.Seed, "cut", rp.Name), end-1)
}

// find returns the entry at p on ref (empty, main, HEAD or a commit); the empty
// path is the root directory.
func (s *Server) find(rp *repo, ref, p string) (node, bool) {
	if ref != "" && !s.names(rp, ref) {
		return node{}, false
	}

	if p == "" {
		return node{dir: true}, true
	}

	for _, n := range s.treeOf(rp) {
		if n.path == p {
			return n, true
		}
	}

	return node{}, false
}

type contentJSON struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Path string `json:"path"`
	SHA  string `json:"sha"`
	Size int    `json:"size"`
}

// listing returns the direct entries of the directory dir, at most 1,000.
func (s *Server) listing(rp *repo, dir string) reply {
	out := []contentJSON{}

	for _, n := range s.treeOf(rp) {
		name, ok := strings.CutPrefix(n.path, dir)
		if ok && dir != "" {
			name, ok = strings.CutPrefix(name, "/")
		}

		if !ok || strings.Contains(name, "/") {
			continue
		}

		if len(out) == maxListing {
			break
		}

		c := contentJSON{Type: "file", Name: name, Path: n.path, SHA: n.sha, Size: len(n.content)}
		if n.dir {
			c.Type = "dir"
		}

		out = append(out, c)
	}

	return jsonReply(http.StatusOK, out)
}

// contents answers GET /repos/{o}/{r}/contents/{path}: for a file, raw bytes
// when Accept asks for raw, else JSON with base64 content; for a directory, a
// JSON listing whatever Accept asks for.
func (s *Server) contents(r *http.Request, rp *repo, p string) reply {
	n, ok := s.find(rp, r.URL.Query().Get("ref"), p)
	if !ok {
		return message(http.StatusNotFound, "Not Found")
	}

	if n.dir {
		return s.listing(rp, p)
	}

	if strings.Contains(r.Header.Get("Accept"), "raw") {
		h := http.Header{}
		h.Set("Content-Type", "application/vnd.github.raw+json")

		return reply{status: http.StatusOK, header: h, body: n.content}
	}

	return jsonReply(http.StatusOK, map[string]any{
		"type": "file", "encoding": "base64", "size": len(n.content), "name": p[strings.LastIndex(p, "/")+1:],
		"path": p, "sha": n.sha, "content": base64.StdEncoding.EncodeToString(n.content),
	})
}

type blobJSON struct {
	ByteSize    int     `json:"byteSize"`
	IsBinary    bool    `json:"isBinary"`
	IsTruncated bool    `json:"isTruncated"`
	Text        *string `json:"text"`
}

// graphql answers the subset of queries organisation mode sends:
// ALIAS: repository(owner: "O", name: "R") { ALIAS: object(expression:
// "REF:PATH") { ... on Blob { ... } } ... } and rateLimit { ... }. Every
// field of a blob is returned whatever the selection. A repository block that
// selects defaultBranchRef also gets the branch with its commit and what the
// listing says of the repository. A query costs 1, the
// minimum of GitHub's formula, which counts connections and finds none here,
// unless ObjectsPerPoint is set; one that costs more than what remains is
// answered and leaves 0. Answers have no ETag: conditional requests are part
// of the REST API.
func (s *Server) graphql(r *http.Request, b *bucket, e *Entry) reply {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxGraphQLBody+1))
	if err != nil {
		return message(http.StatusBadRequest, "Problems reading the body")
	}

	if len(raw) > maxGraphQLBody {
		return message(http.StatusRequestEntityTooLarge, "Body too large")
	}

	var req struct {
		Query string `json:"query"`
	}

	if json.Unmarshal(raw, &req) != nil {
		return message(http.StatusBadRequest, "Problems parsing JSON")
	}

	q := req.Query
	repos := s.reRepo.FindAllStringSubmatchIndex(q, -1)
	withRate := strings.Contains(q, "rateLimit")

	objects := len(s.reObj.FindAllStringIndex(q, -1))

	if (len(repos) == 0 && !withRate) || objects > maxGraphQLObjects {
		return jsonReply(http.StatusBadRequest, map[string]any{"errors": []map[string]string{{"message": "unsupported query"}}})
	}

	cost := 1
	if per := s.cfg.ObjectsPerPoint; per > 0 {
		cost = max(1, (objects+per-1)/per)
	}

	b.remaining = max(0, b.remaining-(cost-1)) // the request itself is charged already

	data := map[string]any{}

	for i, m := range repos {
		alias := "repository"
		if m[2] >= 0 {
			alias = q[m[2]:m[3]]
		}

		end := len(q)
		if i+1 < len(repos) {
			end = repos[i+1][0]
		}

		head := strings.Contains(q[m[1]:end], "defaultBranchRef")
		if head {
			e.Commits++
		}

		// Letter case does not count; the generated names are lower case.
		rp, ok := s.byName[strings.ToLower(q[m[6]:m[7]])]
		if !ok || !strings.EqualFold(q[m[4]:m[5]], s.cfg.Org) {
			data[alias] = nil

			continue
		}

		objs := map[string]any{}
		if head {
			objs["nameWithOwner"], objs["visibility"] = s.cfg.Org+"/"+rp.Name, strings.ToUpper(visibility(rp))
			objs["isPrivate"], objs["isArchived"], objs["isFork"] = rp.Private, rp.Archived, rp.Fork
			objs["defaultBranchRef"] = map[string]any{"name": "main", "target": map[string]string{"oid": rp.Commit}}
		}

		for _, o := range s.reObj.FindAllStringSubmatch(q[m[1]:end], -1) {
			oalias := "object"
			if o[1] != "" {
				oalias = o[1]
			}

			ref, p, _ := strings.Cut(o[2], ":")

			n, ok := s.find(rp, ref, p)
			if !ok || n.dir {
				objs[oalias] = nil

				continue
			}

			bl := blobJSON{ByteSize: len(n.content), IsBinary: bytes.IndexByte(n.content, 0) >= 0}
			bl.IsTruncated = !bl.IsBinary && len(n.content) > maxBlobText

			if !bl.IsBinary {
				end := len(n.content)
				if bl.IsTruncated { // only the first part, cut between two characters
					for end = maxBlobText; end > maxBlobText-utf8.UTFMax && !utf8.RuneStart(n.content[end]); {
						end--
					}
				}

				text := string(n.content[:end])
				bl.Text = &text
			}

			objs[oalias] = bl
		}

		data[alias] = objs
	}

	if withRate {
		data["rateLimit"] = map[string]any{"cost": cost, "remaining": b.remaining, "resetAt": b.reset.UTC().Format(time.RFC3339)}
	}

	return jsonReply(http.StatusOK, map[string]any{"data": data})
}
