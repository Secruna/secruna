// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Limits and fixed values of the client.
const (
	// DefaultMaxRepos is the cut of the listing when the filter gives none.
	DefaultMaxRepos = 1000
	// MaxBlob is the largest file the client fetches (scan-engine §2.10 step 3).
	MaxBlob = 5 << 20

	publicHost      = "api.github.com"
	enterprisePath  = "/api/v3"
	batchSize       = 25       // files per GraphQL query
	commitBatch     = 100      // repositories per commit lookup
	maxBody         = 32 << 20 // a JSON answer; GitHub cuts a tree at 7 MB
	maxPages        = 1000     // listing pages of 100 repositories
	maxSubtrees     = 500      // subtree requests for one truncated tree
	requestTimeout  = 2 * time.Minute
	acceptJSON      = "application/vnd.github+json"
	acceptRaw       = "application/vnd.github.raw+json"
	resourceCore    = "core"
	resourceGraphQL = "graphql"
)

// Errors of the client's operations.
var (
	// ErrPattern means that an include or exclude pattern is not a glob.
	ErrPattern = errors.New("github: an include or exclude pattern is empty or malformed")
	// ErrStatus means that the API answered with an error, with something
	// that does not parse, or without a file that was asked for. Nothing of
	// such an answer is used.
	ErrStatus = errors.New("github: unexpected answer")
	// ErrEmptyRepository means that a repository has no commit, so no tree and
	// no file. The client returns it together with ErrStatus.
	ErrEmptyRepository = errors.New("the repository is empty")
	// ErrName means that an organisation, repository or reference name
	// holds characters the client does not put into a request.
	ErrName = errors.New("github: a name has characters outside the accepted set")
	// ErrClock means that the configuration has no clock or no wait.
	ErrClock = errors.New("github: the configuration needs Now and Sleep")
)

// endpoint is a kind of request. Requests to one endpoint are serial.
type endpoint int

const (
	epList endpoint = iota
	epTree
	epGraphQL
	epContents
	endpoints
)

func (e endpoint) String() string {
	return [...]string{"list repositories", "tree", "blob batch", "contents", ""}[e]
}

func (e endpoint) resource() string {
	if e == epGraphQL {
		return resourceGraphQL
	}

	return resourceCore
}

// Config configures a Client. It has no field for the token: the token is
// read from the environment variable named by TokenEnv and from nowhere else.
// The caller passes the clock and the wait: the client reads no clock of its
// own (scan-engine §5.7; structure test TestSingleClockAccess).
type Config struct {
	APIURL    string                                     // "" is https://api.github.com; else https://<host>/api/v3
	TokenEnv  string                                     // "" is DefaultEnv
	LookupEnv func(string) (string, bool)                // the environment; required
	CacheDir  string                                     // "" sends no conditional request and writes no file
	Transport http.RoundTripper                          // nil is http.DefaultTransport
	Now       func() time.Time                           // the clock; required
	Sleep     func(context.Context, time.Duration) error // waits or returns the context's error; required
	Warn      func(message string)                       // receives the read-only warning; may be nil
}

// Client reads repositories of one GitHub API host. It is safe for
// concurrent use: at most 4 requests are in flight and one per endpoint.
type Client struct {
	rest, graphql string // base address of REST, address of GraphQL
	host          string
	cacheDir      string
	cred          credential
	http          *http.Client
	lim           *limiter
	warn          func(string)
	warned        atomic.Bool
	slots         chan struct{}
	serial        [endpoints]chan struct{}
}

// New validates the configuration and reads the token. It sends nothing.
func New(cfg Config) (*Client, error) {
	if cfg.Now == nil || cfg.Sleep == nil {
		return nil, ErrClock
	}

	u, err := url.Parse(cmp.Or(cfg.APIURL, "https://"+publicHost))
	if err != nil {
		return nil, ErrHost
	}

	p := strings.TrimSuffix(u.Path, "/")
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Host == publicHost && p != "") || (u.Host != publicHost && p != enterprisePath) {
		return nil, ErrHost
	}

	cred, err := readToken(cfg.LookupEnv, cfg.TokenEnv)
	if err != nil {
		return nil, err
	}

	if cfg.CacheDir != "" {
		if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("github: create the cache directory: %w", err)
		}
	}

	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}

	g := guarded{host: u.Host, cred: cred, next: cfg.Transport}
	c := &Client{
		rest: "https://" + u.Host + p, graphql: "https://" + u.Host + "/graphql", host: u.Host,
		cacheDir: cfg.CacheDir, cred: cred, warn: cfg.Warn, slots: make(chan struct{}, maxInFlight),
		http: &http.Client{Transport: g, CheckRedirect: g.checkRedirect, Timeout: requestTimeout},
		lim:  newLimiter(cfg.Now, cfg.Sleep),
	}

	if p == enterprisePath {
		c.graphql = "https://" + u.Host + "/api/graphql"
	}

	for i := range c.serial {
		c.serial[i] = make(chan struct{}, 1)
	}

	return c, nil
}

// do takes the endpoint's turn and one of the 4 slots, then sends.
func (c *Client) do(ctx context.Context, ep endpoint, limit int64, build func() (*http.Request, error)) (int, http.Header, []byte, error) {
	select {
	case c.serial[ep] <- struct{}{}:
		defer func() { <-c.serial[ep] }()
	case <-ctx.Done():
		return 0, nil, nil, ctx.Err()
	}

	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return 0, nil, nil, ctx.Err()
	}

	return c.send(ctx, ep, limit, build)
}

// cached is one file of the cache directory: an answer and its ETag.
type cached struct {
	ETag string `json:"etag"`
	Link string `json:"link,omitempty"`
	Body []byte `json:"body"`
}

// cacheFile opens the cache directory and names the file of a request.
func (c *Client) cacheFile(u, accept string) (*os.Root, string, bool) {
	if c.cacheDir == "" {
		return nil, "", false
	}

	root, err := os.OpenRoot(c.cacheDir)
	if err != nil {
		return nil, "", false
	}

	sum := sha256.Sum256([]byte(accept + "\n" + u))

	return root, hex.EncodeToString(sum[:16]) + ".json", true
}

// get performs a GET and returns the body and the Link header. With a
// cache directory the request is conditional, a 304 is answered from the
// cache and a 200 with an ETag is stored (mode 0600). A cache file that
// cannot be read, parsed or written is the same as none.
func (c *Client) get(ctx context.Context, ep endpoint, u, accept string, limit int64) ([]byte, string, error) {
	var old cached

	root, name, caching := c.cacheFile(u, accept)
	if caching {
		defer func() { _ = root.Close() }()

		if data, err := root.ReadFile(name); err != nil || json.Unmarshal(data, &old) != nil || int64(len(old.Body)) > limit {
			old = cached{}
		}
	}

	status, header, body, err := c.do(ctx, ep, limit, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}

		req.Header.Set("Accept", accept)

		if old.ETag != "" {
			req.Header.Set("If-None-Match", old.ETag)
		}

		return req, nil
	})

	switch {
	case err != nil:
		return nil, "", err
	case status == http.StatusNotModified && old.ETag != "":
		return old.Body, old.Link, nil
	case ep == epTree && status == http.StatusConflict && emptyRepository(body):
		return nil, "", fmt.Errorf("%w: %w", ErrStatus, ErrEmptyRepository)
	case status != http.StatusOK:
		return nil, "", fmt.Errorf("%w: %s: status %d", ErrStatus, ep, status)
	}

	link := header.Get("Link")

	// An answer that repeats the token is used but never stored.
	if etag := header.Get("ETag"); caching && etag != "" && !c.cred.in(body) && !c.cred.in([]byte(etag+"\n"+link)) {
		if data, err := json.Marshal(cached{ETag: etag, Link: link, Body: body}); err == nil {
			_ = root.WriteFile(name, data, 0o600)
		}
	}

	return body, link, nil
}

// emptyRepository reports whether the body of a 409 for a tree says that the
// repository has no commit. Any other conflict says nothing about its files.
func emptyRepository(body []byte) bool {
	var ans struct {
		Message string `json:"message"`
	}

	return json.Unmarshal(body, &ans) == nil && ans.Message == "Git Repository is empty."
}

// Repo is one repository of a listing. Commit is the commit that its default
// branch had when Commits asked for it, "" when unknown: a listing does not
// tell it.
type Repo struct {
	Owner, Name   string
	DefaultBranch string
	Commit        string
	Visibility    string
	Private       bool
	Archived      bool
	Fork          bool
}

// ref is what requests for the content of the repository name: the commit,
// so that they all see the same files, or the branch when it is unknown.
func (r Repo) ref() string { return cmp.Or(r.Commit, r.DefaultBranch) }

// Filter selects repositories of a listing (scan-engine §2.10 step 1).
type Filter struct {
	Include         []string // doublestar globs on owner/name; none includes all
	Exclude         []string // doublestar globs on owner/name
	IncludeArchived bool
	IncludeForks    bool
	MaxRepos        int // 0 is DefaultMaxRepos
}

// quotable reports whether s can stand between the double quotes of a
// GraphQL string as it is: printable ASCII without quote or backslash.
func quotable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' })
}

// name reports whether s is acceptable as an owner or a repository name in
// an address and in a query.
func name(s string) bool {
	return s != "" && s != "." && s != ".." && quotable(s) && !strings.ContainsAny(s, " /:?#%")
}

// validPattern reports whether p is a glob the filter accepts.
func validPattern(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if _, err := path.Match(seg, ""); err != nil || seg == "" {
			return false
		}
	}

	return true
}

// globMatch matches the /-separated segments of a name against those of a
// valid pattern: "**" is a whole segment for zero or more segments, the
// others follow path.Match and never cross a "/".
func globMatch(pat, segs []string) bool {
	switch {
	case len(pat) == 0:
		return len(segs) == 0
	case pat[0] == "**":
		for i := range len(segs) + 1 {
			if globMatch(pat[1:], segs[i:]) {
				return true
			}
		}

		return false
	case len(segs) == 0:
		return false
	}

	ok, _ := path.Match(pat[0], segs[0])

	return ok && globMatch(pat[1:], segs[1:])
}

func matchAny(patterns []string, full string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		return globMatch(strings.Split(p, "/"), strings.Split(full, "/"))
	})
}

// ListRepos lists the repositories of an organisation, page by page,
// applies the filter, sorts by name and cuts at the maximum. It returns the
// repositories and how many matched before the cut.
func (c *Client) ListRepos(ctx context.Context, org string, f Filter) ([]Repo, int, error) {
	if slices.ContainsFunc(slices.Concat(f.Include, f.Exclude), func(p string) bool { return !validPattern(p) }) {
		return nil, 0, ErrPattern
	}

	if !name(org) {
		return nil, 0, ErrName
	}

	var out []Repo

	next := c.rest + "/orgs/" + org + "/repos?type=all&per_page=100"
	for page := 0; next != ""; page++ {
		if page == maxPages {
			return nil, 0, ErrTooLarge
		}

		body, link, err := c.get(ctx, epList, next, acceptJSON, maxBody)
		if err != nil {
			return nil, 0, err
		}

		var raw []struct {
			Name  string `json:"name"`
			Owner struct {
				Login string `json:"login"`
			} `json:"owner"`
			DefaultBranch string `json:"default_branch"`
			Visibility    string `json:"visibility"`
			Private       bool   `json:"private"`
			Archived      bool   `json:"archived"`
			Fork          bool   `json:"fork"`
		}

		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, 0, fmt.Errorf("%w: %s: the answer does not parse", ErrStatus, epList)
		}

		for _, r := range raw {
			if !name(r.Owner.Login) || !name(r.Name) {
				return nil, 0, ErrName
			}

			full := r.Owner.Login + "/" + r.Name
			if (r.Archived && !f.IncludeArchived) || (r.Fork && !f.IncludeForks) ||
				(len(f.Include) > 0 && !matchAny(f.Include, full)) || matchAny(f.Exclude, full) {
				continue
			}

			out = append(out, Repo{
				Owner: r.Owner.Login, Name: r.Name, DefaultBranch: r.DefaultBranch, Visibility: r.Visibility,
				Private: r.Private, Archived: r.Archived, Fork: r.Fork,
			})
		}

		if next, err = c.nextPage(link); err != nil {
			return nil, 0, err
		}
	}

	slices.SortFunc(out, func(a, b Repo) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Owner, b.Owner)) })

	return out[:min(len(out), cmp.Or(max(f.MaxRepos, 0), DefaultMaxRepos))], len(out), nil
}

// nextPage returns the rel="next" address of a Link header, or "". An
// address on another host is refused.
func (c *Client) nextPage(link string) (string, error) {
	for part := range strings.SplitSeq(link, ",") {
		target, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.Contains(params, `rel="next"`) {
			continue
		}

		u, err := url.Parse(strings.Trim(target, "<> "))
		if err != nil || u.Scheme != "https" || u.Host != c.host {
			return "", ErrHost
		}

		return u.String(), nil
	}

	return "", nil
}

// Entry is one entry of a repository tree.
type Entry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"` // blob, tree or commit
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// query sends a GraphQL query and decodes the answer into ans. An answer that
// is not 200 or does not parse is ErrStatus; errors that the answer lists are
// left to the caller.
func (c *Client) query(ctx context.Context, q string, ans any) error {
	payload, err := json.Marshal(map[string]string{"query": q})
	if err != nil {
		return errors.Join(ErrRequest, err)
	}

	status, _, body, err := c.do(ctx, epGraphQL, maxBody, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.graphql, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}

		return req, err
	})
	if err != nil {
		return err
	}

	if status != http.StatusOK || json.Unmarshal(body, ans) != nil {
		return fmt.Errorf("%w: %s: status %d", ErrStatus, epGraphQL, status)
	}

	return nil
}

// objectID reports whether s is a git object id: 40 hex digits, or 64 in a
// repository of the SHA-256 object format.
func objectID(s string) bool {
	_, err := hex.DecodeString(s)

	return err == nil && (len(s) == 40 || len(s) == 64)
}

// Commits returns repos with what the API says of each now: the default
// branch and its commit, the visibility and the letter case of the name. One
// GraphQL query asks for 100 repositories. A repository that the answer does
// not show, shows under another name or shows without a usable commit stays
// as it is, with Commit "": unknown, which does not mean that it is empty.
func (c *Client) Commits(ctx context.Context, repos []Repo) ([]Repo, error) {
	out := slices.Clone(repos)

	for i, r := range out {
		if !name(r.Owner) || !name(r.Name) {
			return nil, ErrName
		}

		out[i].Commit = ""
	}

	for batch := range slices.Chunk(out, commitBatch) {
		var q strings.Builder

		q.WriteString("query {")

		for i, r := range batch {
			fmt.Fprintf(&q, ` r%d: repository(owner: "%s", name: "%s") { nameWithOwner visibility isPrivate isArchived isFork defaultBranchRef { name target { oid } } }`, i, r.Owner, r.Name)
		}

		q.WriteString(" rateLimit { cost remaining resetAt } }")

		// A repository that the token may not see is null and has an entry
		// in the errors of the answer; the others are still answered.
		var ans struct {
			Data map[string]*struct {
				NameWithOwner    string `json:"nameWithOwner"`
				Visibility       string `json:"visibility"`
				IsPrivate        bool   `json:"isPrivate"`
				IsArchived       bool   `json:"isArchived"`
				IsFork           bool   `json:"isFork"`
				DefaultBranchRef struct {
					Name   string `json:"name"`
					Target struct {
						OID string `json:"oid"`
					} `json:"target"`
				} `json:"defaultBranchRef"`
			} `json:"data"`
		}

		if err := c.query(ctx, q.String(), &ans); err != nil {
			return nil, err
		}

		for i, r := range batch {
			a := ans.Data[fmt.Sprintf("r%d", i)]
			if a == nil || !strings.EqualFold(a.NameWithOwner, r.Owner+"/"+r.Name) {
				continue
			}

			owner, repo, _ := strings.Cut(a.NameWithOwner, "/")
			if branch := a.DefaultBranchRef; name(owner) && name(repo) && branch.Name != "" && objectID(branch.Target.OID) {
				batch[i] = Repo{
					Owner: owner, Name: repo, DefaultBranch: branch.Name, Commit: branch.Target.OID,
					Visibility: strings.ToLower(a.Visibility), Private: a.IsPrivate, Archived: a.IsArchived, Fork: a.IsFork,
				}
			}
		}
	}

	return out, nil
}

// Tree is the tree of a repository's default branch. When Truncated, the
// API cut the recursive listing: Entries then holds the top level and
// everything below the six configuration directories, and nothing of the
// other directories.
type Tree struct {
	SHA       string
	Entries   []Entry
	Truncated bool
}

func (c *Client) tree(ctx context.Context, r Repo, ref, query string) (sha string, entries []Entry, truncated bool, err error) {
	u := c.rest + "/repos/" + r.Owner + "/" + r.Name + "/git/trees/" + url.PathEscape(ref) + query

	body, _, err := c.get(ctx, epTree, u, acceptJSON, maxBody)
	if err != nil {
		return "", nil, false, err
	}

	var t struct {
		SHA       string  `json:"sha"`
		Tree      []Entry `json:"tree"`
		Truncated bool    `json:"truncated"`
	}

	if err := json.Unmarshal(body, &t); err != nil || t.SHA == "" {
		return "", nil, false, fmt.Errorf("%w: %s: the answer does not parse", ErrStatus, epTree)
	}

	return t.SHA, t.Tree, t.Truncated, nil
}

// Tree fetches the tree of the default branch with one recursive request, at
// r.Commit when it is known.
// If the answer is truncated, it walks from the root by tree SHA without
// recursion into .github, .claude, .cursor, .codex, .vscode and
// .devcontainer (scan-engine §2.10 step 2).
func (c *Client) Tree(ctx context.Context, r Repo) (Tree, error) {
	if !name(r.Owner) || !name(r.Name) || r.ref() == "" {
		return Tree{}, ErrName
	}

	sha, entries, truncated, err := c.tree(ctx, r, r.ref(), "?recursive=1")
	if err != nil || !truncated {
		return Tree{SHA: sha, Entries: entries}, err
	}

	type dir struct{ path, sha string }

	out := Tree{SHA: sha, Truncated: true}
	queue := []dir{{"", sha}}

	for n := 0; len(queue) > 0; n++ {
		d := queue[0]
		queue = queue[1:]

		if n == maxSubtrees {
			return Tree{}, ErrTooLarge
		}

		_, sub, _, err := c.tree(ctx, r, d.sha, "")
		if err != nil {
			return Tree{}, err
		}

		for _, e := range sub {
			wanted := d.path != "" || slices.Contains([]string{".github", ".claude", ".cursor", ".codex", ".vscode", ".devcontainer"}, e.Path)
			e.Path = strings.TrimPrefix(d.path+"/"+e.Path, "/")
			out.Entries = append(out.Entries, e)

			if e.Type == "tree" && wanted {
				queue = append(queue, dir{e.Path, e.SHA})
			}
		}
	}

	slices.SortFunc(out.Entries, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })

	return out, nil
}

// Blobs fetches files of a repository at ref (a commit SHA or a branch)
// and returns their bytes by path. Files go into GraphQL queries of 25
// aliases; a binary or truncated one, and a path or ref that cannot stand
// in a query as it is, is fetched with a raw contents request (step 4). A
// file that is missing makes the whole call fail.
func (c *Client) Blobs(ctx context.Context, r Repo, ref string, paths []string) (map[string][]byte, error) {
	if !name(r.Owner) || !name(r.Name) || ref == "" {
		return nil, ErrName
	}

	out := make(map[string][]byte, len(paths))

	var inline, raw []string

	for _, p := range paths {
		if quotable(ref) && !strings.Contains(ref, ":") && quotable(p) {
			inline = append(inline, p)
		} else {
			raw = append(raw, p)
		}
	}

	for batch := range slices.Chunk(inline, batchSize) {
		var q strings.Builder

		fmt.Fprintf(&q, `query { repository(owner: "%s", name: "%s") {`, r.Owner, r.Name)

		for i, p := range batch {
			fmt.Fprintf(&q, ` b%d: object(expression: "%s:%s") { ... on Blob { byteSize isBinary isTruncated text } }`, i, ref, p)
		}

		q.WriteString(" } rateLimit { cost remaining resetAt } }")

		var ans struct {
			Data struct {
				Repository map[string]*struct {
					IsBinary    bool    `json:"isBinary"`
					IsTruncated bool    `json:"isTruncated"`
					Text        *string `json:"text"`
				} `json:"repository"`
			} `json:"data"`
			Errors []json.RawMessage `json:"errors"`
		}

		if err := c.query(ctx, q.String(), &ans); err != nil {
			return nil, err
		}

		if len(ans.Errors) > 0 {
			return nil, fmt.Errorf("%w: %s: the answer lists errors", ErrStatus, epGraphQL)
		}

		for i, p := range batch {
			switch b := ans.Data.Repository[fmt.Sprintf("b%d", i)]; {
			case b == nil:
				return nil, fmt.Errorf("%w: %s: a file is not in the repository at this commit", ErrStatus, epGraphQL)
			case b.IsBinary || b.IsTruncated || b.Text == nil:
				raw = append(raw, p)
			default:
				out[p] = []byte(*b.Text)
			}
		}
	}

	for _, p := range raw {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			segs[i] = url.PathEscape(s)
		}

		u := c.rest + "/repos/" + r.Owner + "/" + r.Name + "/contents/" + strings.Join(segs, "/") + "?ref=" + url.QueryEscape(ref)

		body, _, err := c.get(ctx, epContents, u, acceptRaw, MaxBlob)
		if err != nil {
			return nil, err
		}

		out[p] = body
	}

	return out, nil
}
