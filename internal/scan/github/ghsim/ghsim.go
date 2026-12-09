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
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits of the simulator's inputs.
const (
	maxGraphQLBody    = 1 << 20
	maxGraphQLObjects = 100
	maxBlobText       = 512 << 10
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
// requests before the retry-after has passed get the same answer.
type Injection struct {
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
	RemainingBefore int    // primary-limit remaining when the request arrived
	Remaining       int
}

type bucket struct {
	remaining int
	reset     time.Time
}

// Server is the simulator; it is an http.Handler and safe for concurrent use.
type Server struct {
	cfg     Config
	repos   []*repo
	byName  map[string]*repo
	inject  map[int]Injection
	reRepo  *regexp.Regexp
	reObj   *regexp.Regexp
	mu      sync.Mutex
	seq     int
	authSeq int // authenticated requests, the numbering of Injection.At
	log     []Entry
	buckets map[string]*bucket
	blocked time.Time
	status  int
	cached  *repo // the repository whose tree is in nodes; one, to bound memory
	nodes   []node
}

// treeOf returns the tree of rp, built at most once in a row per repository.
func (s *Server) treeOf(rp *repo) []node {
	if s.cached != rp {
		s.cached, s.nodes = rp, rp.tree(s.cfg.Seed)
	}

	return s.nodes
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
	case cfg.PrimaryLimit < 1 || cfg.Latency < 0:
		return nil, errors.New("ghsim: primary limit must be positive and latency not negative")
	}

	s := &Server{
		cfg: cfg, byName: map[string]*repo{}, inject: map[int]Injection{},
		reRepo: regexp.MustCompile(`(?:(\w+)\s*:\s*)?repository\s*\(\s*owner\s*:\s*"([^"\\]*)"\s*,\s*name\s*:\s*"([^"\\]*)"\s*\)`),
		reObj:  regexp.MustCompile(`(?:(\w+)\s*:\s*)?object\s*\(\s*expression\s*:\s*"([^"\\]*)"\s*\)`),
	}

	for _, in := range cfg.Inject {
		if in.At < 1 || in.RetryAfter < 1 || (in.Status != http.StatusForbidden && in.Status != http.StatusTooManyRequests) {
			return nil, errors.New("ghsim: an injection needs At >= 1, RetryAfter >= 1 and status 403 or 429")
		}

		s.inject[in.At] = in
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

// Repos returns the generated repositories in listing order.
func (s *Server) Repos() []Repo {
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
	if in.Host = r.URL.Host; r.Body != nil {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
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
	if in, ok := s.inject[s.authSeq]; ok {
		s.blocked, s.status = now.Add(time.Duration(in.RetryAfter)*time.Second), in.Status
	}

	switch {
	case now.Before(s.blocked):
		res = message(s.status, "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.")
		res.header.Set("Retry-After", strconv.FormatInt(int64((s.blocked.Sub(now)+time.Second-1)/time.Second), 10))
	case b.remaining == 0:
		res = message(http.StatusForbidden, "API rate limit exceeded")
	default:
		b.remaining--
		res = s.route(r, b)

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

	e.Remaining = b.remaining
	res.header.Set("X-RateLimit-Limit", strconv.Itoa(s.cfg.PrimaryLimit))
	res.header.Set("X-RateLimit-Remaining", strconv.Itoa(b.remaining))
	res.header.Set("X-RateLimit-Reset", strconv.FormatInt(b.reset.Unix(), 10))
	res.header.Set("X-RateLimit-Used", strconv.Itoa(s.cfg.PrimaryLimit-b.remaining))
	res.header.Set("X-RateLimit-Resource", e.Resource)

	return res
}

// route dispatches an admitted request; b is its primary-limit bucket.
func (s *Server) route(r *http.Request, b *bucket) reply {
	if r.URL.Path == "/graphql" || r.URL.Path == "/api/graphql" {
		if r.Method != http.MethodPost {
			return message(http.StatusNotFound, "Not Found")
		}

		return s.graphql(r, b)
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
	case p[3] == "contents" && len(p) > 4:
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

	for i := (page - 1) * per; i < min(page*per, len(s.repos)); i++ {
		rp := s.repos[i]
		vis := "public"

		if rp.Private {
			vis = "private"
		}

		out = append(out, repoJSON{
			ID: i + 1, Name: rp.Name, FullName: s.cfg.Org + "/" + rp.Name, Owner: ownerJSON{s.cfg.Org},
			Private: rp.Private, Visibility: vis, Fork: rp.Fork, Archived: rp.Archived, DefaultBranch: "main",
		})
	}

	res := jsonReply(http.StatusOK, out)
	last := max(1, (len(s.repos)+per-1)/per)
	link := func(p int, rel string) string {
		q.Set("page", strconv.Itoa(p))

		return fmt.Sprintf(`<%s%s?%s>; rel=%q`, base(r), r.URL.Path, q.Encode(), rel)
	}

	if page < last {
		res.header.Set("Link", link(page+1, "next")+", "+link(last, "last"))
	}

	return res
}

func base(r *http.Request) string {
	if r.TLS != nil {
		return "https://" + r.Host
	}

	return "http://" + r.Host
}

// resolve returns the directory a tree reference names: main, the commit or
// a tree SHA of r; ok is false when the reference is unknown.
func (s *Server) resolve(rp *repo, nodes []node, ref string) (dir, sha string, ok bool) {
	if ref == "main" || ref == rp.Commit || ref == sha40(s.cfg.Seed, rp.Name, "tree", "") {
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
// recursive root tree of a truncated repository lists only the top-level
// entries, with truncated: true; their subtree SHAs reach the rest.
func (s *Server) tree(r *http.Request, rp *repo, ref string) reply {
	nodes := s.treeOf(rp)

	dir, sha, ok := s.resolve(rp, nodes, ref)
	if !ok {
		return message(http.StatusNotFound, "Not Found")
	}

	recursive := r.URL.Query().Get("recursive") != ""
	truncated := recursive && dir == "" && rp.Truncated
	prefix := ""

	if dir != "" {
		prefix = dir + "/"
	}

	out := []entryJSON{}

	for _, n := range nodes {
		rel, ok := strings.CutPrefix(n.path, prefix)
		if !ok || ((!recursive || truncated) && strings.Contains(rel, "/")) {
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

// blob returns the file at p on ref (empty, main or the commit).
func (s *Server) blob(rp *repo, ref, p string) (node, bool) {
	if ref != "" && ref != "main" && ref != rp.Commit {
		return node{}, false
	}

	for _, n := range s.treeOf(rp) {
		if n.path == p && !n.dir {
			return n, true
		}
	}

	return node{}, false
}

// contents answers GET /repos/{o}/{r}/contents/{path}: raw bytes when Accept
// asks for raw, else JSON with base64 content. Directories are not served.
func (s *Server) contents(r *http.Request, rp *repo, p string) reply {
	n, ok := s.blob(rp, r.URL.Query().Get("ref"), p)
	if !ok {
		return message(http.StatusNotFound, "Not Found")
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
// field of a blob is returned whatever the selection; a query costs 1.
func (s *Server) graphql(r *http.Request, b *bucket) reply {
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

	if (len(repos) == 0 && !withRate) || len(s.reObj.FindAllStringIndex(q, -1)) > maxGraphQLObjects {
		return jsonReply(http.StatusBadRequest, map[string]any{"errors": []map[string]string{{"message": "unsupported query"}}})
	}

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

		rp, ok := s.byName[q[m[6]:m[7]]]
		if !ok || q[m[4]:m[5]] != s.cfg.Org {
			data[alias] = nil

			continue
		}

		objs := map[string]any{}

		for _, o := range s.reObj.FindAllStringSubmatch(q[m[1]:end], -1) {
			oalias := "object"
			if o[1] != "" {
				oalias = o[1]
			}

			ref, p, _ := strings.Cut(o[2], ":")

			n, ok := s.blob(rp, ref, p)
			if !ok {
				objs[oalias] = nil

				continue
			}

			bl := blobJSON{ByteSize: len(n.content), IsBinary: bytes.IndexByte(n.content, 0) >= 0}
			bl.IsTruncated = !bl.IsBinary && len(n.content) > maxBlobText

			if !bl.IsBinary && !bl.IsTruncated {
				text := string(n.content)
				bl.Text = &text
			}

			objs[oalias] = bl
		}

		data[alias] = objs
	}

	if withRate {
		data["rateLimit"] = map[string]any{"cost": 1, "remaining": b.remaining, "resetAt": b.reset.UTC().Format(time.RFC3339)}
	}

	return jsonReply(http.StatusOK, map[string]any{"data": data})
}
