// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/internal/scan/rules"
)

// errEgressRefused is the answer of the recording proxy for another host and
// of the tripwires: nothing is forwarded and nothing is dialled.
var errEgressRefused = errors.New("egress test: refused, not forwarded")

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// egress stands where the recording proxy of the egress gate stands for a
// traced binary: between the client of organisation mode and the network.
// It notes the authority of every request as a CONNECT line names it, hands
// a request for the one allowed authority to the simulator in process, and
// refuses every other one without forwarding it. Its tripwires record what
// goes around the configured transport.
type egress struct {
	allowed string            // the one authority forwarded: host:443, https
	next    http.RoundTripper // the simulator

	mu      sync.Mutex
	hosts   []string          // the authority of every request that reached the proxy
	stray   []string          // the host of every request sent through http.DefaultTransport
	lookups int               // connections the default resolver asked for, one or more per name looked up
	fields  map[string]string // what the forwarded requests carried, by name: endpoint, query parameter, header, body key
	values  bytes.Buffer      // the path, the decoded query values, the header values but Authorization and the body of every forwarded request
	local   string            // the directory of the run's local files: a path that no request may carry
}

// undocumented returns what the forwarded requests sent (endpoints, query
// parameters, headers, body keys) that the cell "Fields sent" does not name.
func (e *egress) undocumented(cell string) []string {
	var bad []string

	for _, name := range slices.Sorted(maps.Keys(e.fields)) {
		if !strings.Contains(cell, "`"+name+"`") {
			bad = append(bad, fmt.Sprintf("the run sent the %s %s, which the organisation-mode row of PRIVACY.md does not list", e.fields[name], name))
		}
	}

	return bad
}

// carried returns what the forwarded requests sent that the
// organisation-mode row of PRIVACY.md says is not sent: the content of a
// scanned file (the two content fixtures of the run) or a local path.
func (e *egress) carried() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	var bad []string

	for _, v := range []string{contentMarker, "Answer briefly.", e.local} {
		if v != "" && bytes.Contains(e.values.Bytes(), []byte(v)) {
			bad = append(bad, fmt.Sprintf("a forwarded request carried %q: file content or a local path", v))
		}
	}

	return bad
}

// authority is host:port of an address; an address that is not https keeps
// its scheme, so that it never equals the allowed authority.
func authority(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}

	if a := net.JoinHostPort(u.Hostname(), port); u.Scheme == "https" {
		return a
	}

	return u.Scheme + "://" + net.JoinHostPort(u.Hostname(), port)
}

// endpoint names the kind of a request by method and path; the /api/v3
// prefix and the GraphQL path of an Enterprise Server are those of the
// public host. A request of no known kind keeps its path.
func endpointOf(method, p string) string {
	p = strings.TrimPrefix(p, "/api/v3")
	seg := strings.Split(strings.Trim(p, "/"), "/")
	repo := len(seg) >= 4 && seg[0] == "repos"

	switch {
	case method == http.MethodPost && (p == "/graphql" || p == "/api/graphql"):
		return "POST /graphql"
	case method != http.MethodGet:
	case len(seg) == 3 && seg[0] == "orgs" && seg[2] == "repos":
		return "GET /orgs/{org}/repos"
	case repo && len(seg) == 6 && seg[3] == "git" && seg[4] == "trees":
		return "GET /repos/{owner}/{repo}/git/trees/{ref}"
	case repo && len(seg) > 4 && seg[3] == "contents":
		return "GET /repos/{owner}/{repo}/contents/{path}"
	case repo && strings.Join(seg[3:], "/") == "actions/permissions/workflow":
		return "GET /repos/{owner}/{repo}/actions/permissions/workflow"
	}

	return method + " " + p
}

// RoundTrip implements http.RoundTripper.
func (e *egress) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}

	a := authority(r.URL)

	e.mu.Lock()
	e.hosts = append(e.hosts, a)

	if a == e.allowed {
		if e.fields == nil {
			e.fields = map[string]string{}
		}

		e.fields[endpointOf(r.Method, r.URL.Path)] = "endpoint"
		e.values.WriteString(r.URL.Path + "\n")

		for k, vs := range r.URL.Query() {
			e.fields[k] = "query parameter"
			e.values.WriteString(strings.Join(vs, "\n") + "\n")
		}

		for k, vs := range r.Header {
			e.fields[k] = "header"

			if k != "Authorization" {
				e.values.WriteString(strings.Join(vs, "\n") + "\n")
			}
		}

		e.values.Write(append(body, '\n'))

		var keys map[string]json.RawMessage
		if len(body) > 0 && json.Unmarshal(body, &keys) != nil {
			e.fields["a body that is not a JSON object"] = "body"
		}

		for k := range keys {
			e.fields[k] = "body key"
		}
	}
	e.mu.Unlock()

	if a != e.allowed {
		return nil, errEgressRefused
	}

	out := r.Clone(r.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))

	return e.next.RoundTrip(out)
}

// arm replaces, until the test ends, the two ways around the configured
// transport that the standard library offers: http.DefaultTransport, which
// http.Get and a client without a transport use, and net.DefaultResolver,
// which every dial of a host name asks. Both record and refuse. A test
// that arms them does not run in parallel with others.
func (e *egress) arm(t *testing.T) {
	t.Helper()

	transport, resolver := http.DefaultTransport, net.DefaultResolver

	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = transport, resolver })

	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		e.mu.Lock()
		e.stray = append(e.stray, r.URL.Host)
		e.mu.Unlock()

		return nil, errEgressRefused
	})
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		e.mu.Lock()
		e.lookups++
		e.mu.Unlock()

		return nil, errEgressRefused
	}}
}

// problems returns what the record holds against the rule that only the
// configured host is contacted; nothing when the set of recorded
// authorities is exactly the allowed one, no request went around the proxy
// and no name was looked up. A record without a request never holds.
func (e *egress) problems() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	var bad []string

	set := slices.Compact(slices.Sorted(slices.Values(e.hosts)))
	if len(set) == 0 {
		bad = append(bad, "the proxy recorded no request: nothing was observed")
	}

	for _, h := range set {
		if h != e.allowed {
			bad = append(bad, fmt.Sprintf("a request for %s reached the proxy; only %s is allowed", h, e.allowed))
		}
	}

	for _, h := range slices.Compact(slices.Sorted(slices.Values(e.stray))) {
		bad = append(bad, fmt.Sprintf("a request for %s went around the configured transport", h))
	}

	if e.lookups > 0 {
		bad = append(bad, fmt.Sprintf("the default resolver was asked to look up a name (%d connections to a name server)", e.lookups))
	}

	return bad
}

// egressRepos is the size of the organisation of the egress runs.
const egressRepos = 6

// egressRun scans the simulated organisation acme twice with the scan
// stages, the settings request and a cache directory (the second run sends
// conditional requests), through a recording proxy that allows one
// authority. apiURL is the value of --github-api-url, "" for the public
// host. leak runs before the scan stages of each repository; wrap changes
// the answers of the simulator. Both may be nil.
func egressRun(t *testing.T, apiURL, allowed string, stages github.Pipeline, leak func(context.Context), wrap func(http.Handler) http.Handler) (*egress, *ghsim.Server, github.Result, error) {
	t.Helper()

	clock := ghsim.NewClock(start())
	// A text over the simulator's GraphQL limit is refetched as a raw file.
	files := append(catalogue(), ghsim.File{Path: ".cursor/rules/large.mdc", Content: bytes.Repeat([]byte("Answer briefly.\n"), 40<<10)})

	sim, err := ghsim.New(ghsim.Config{
		Org: "acme", Seed: 3, Repos: egressRepos, MinEntries: 14, MaxEntries: 90, TruncatedPercent: 25,
		Latency: 150 * time.Millisecond, PrimaryLimit: 5000, Files: files, Clock: clock,
	})
	if err != nil {
		t.Fatalf("ghsim.New: %v", err)
	}

	var answers http.Handler = sim
	if wrap != nil {
		answers = wrap(sim)
	}

	e := &egress{allowed: allowed, next: &wire{h: answers}}
	e.arm(t)

	env := &env{clock: clock}
	cfg := env.config()
	e.local = t.TempDir()
	cfg.APIURL, cfg.Transport, cfg.CacheDir = apiURL, e, e.local

	c, err := github.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// The second scan is there for its conditional requests; a stand-in
	// that walks each tree takes the place of the scan stages in it.
	var res github.Result

	for _, run := range []github.Pipeline{stages, newPipe(t).run} {
		res, err = c.Scan(t.Context(), github.Options{
			Org: "acme", Filter: github.Filter{IncludeArchived: true, IncludeForks: true}, Settings: true,
			Pipeline: func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
				if leak != nil {
					leak(ctx)
				}

				return run(ctx, u)
			},
		})
		if err != nil {
			break
		}
	}

	return e, sim, res, err
}

// scanned counts the repositories of a result that were assessed.
func scanned(res github.Result) (n int) {
	for _, o := range res.Repos {
		if o.Status == github.StatusDone {
			n++
		}
	}

	return n
}

// organisationRow returns the row of the host table of PRIVACY.md whose
// command cell names --github-org.
func organisationRow(t *testing.T) string {
	t.Helper()

	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}

	for line := range strings.SplitSeq(string(doc), "\n") {
		if cols := strings.Split(line, "|"); len(cols) == 7 && strings.Contains(cols[2], "`secruna scan --github-org ORG`") {
			return line
		}
	}

	t.Fatal("PRIVACY.md has no host row for organisation mode (`secruna scan --github-org ORG`)")

	return ""
}

// TestOrganisationModeContactsOnlyTheConfiguredHost is the egress run of
// organisation mode (NFR-2.2, NFR-0.1, SEC-20). A whole scan of the
// simulated organisation behind the recording proxy records exactly one
// host, api.github.com or the Enterprise Server host of --github-api-url;
// no request goes around the proxy and no name is looked up. Everything the
// run sends (endpoints, query parameters, headers, body keys) is named in
// the organisation-mode row of PRIVACY.md with the host and the flags. The
// binary has no --github-org flag yet: the run starts the client that the
// flag will start, in process, and no binary is traced. Not parallel: the
// tripwires replace http.DefaultTransport and net.DefaultResolver.
func TestOrganisationModeContactsOnlyTheConfiguredHost(t *testing.T) {
	row := strings.Split(organisationRow(t), "|")

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatalf("rules: %v", err)
	}

	// The scan stages of the engine, with every built-in rule.
	stages := engine.GitHubPipeline(engine.Options{Rules: all})

	for _, tc := range []struct{ flags, apiURL, host string }{
		{"--github-org acme", "", "api.github.com"},
		{"--github-org acme --github-api-url https://ghes.example.test/api/v3", "https://ghes.example.test/api/v3", "ghes.example.test"},
	} {
		t.Run(tc.flags, func(t *testing.T) {
			e, sim, res, err := egressRun(t, tc.apiURL, tc.host+":443", stages, nil, nil)
			if err != nil || !res.Complete || scanned(res) != egressRepos {
				t.Fatalf("scan: %d of %d repositories, complete %v, error %v", scanned(res), egressRepos, res.Complete, err)
			}

			for _, p := range append(e.problems(), e.carried()...) {
				t.Error(p)
			}

			// Not vacuous: every request the simulator answered came through
			// the proxy, and the run used every kind of request.
			if n := len(sim.Log()); n < 4*egressRepos || n != len(e.hosts) {
				t.Errorf("the simulator answered %d requests, the proxy recorded %d; want the same number, at least %d", n, len(e.hosts), 4*egressRepos)
			}

			for _, want := range []string{
				"GET /orgs/{org}/repos", "GET /repos/{owner}/{repo}/git/trees/{ref}", "GET /repos/{owner}/{repo}/contents/{path}",
				"GET /repos/{owner}/{repo}/actions/permissions/workflow", "POST /graphql", "Authorization", "If-None-Match", "query",
			} {
				if e.fields[want] == "" {
					t.Errorf("the run sent no %s: the record does not cover it", want)
				}
			}

			for _, p := range e.undocumented(row[5]) {
				t.Error(p)
			}

			t.Logf("secruna scan %s: recorded hosts %s; %d requests; 0 requests around the proxy; 0 name lookups",
				tc.flags, strings.Join(slices.Compact(slices.Sorted(slices.Values(e.hosts))), ", "), len(e.hosts))
		})
	}

	for _, want := range []string{"`api.github.com`", "`--github-api-url"} {
		if !strings.Contains(row[3], want) {
			t.Errorf("the hosts cell of the organisation-mode row lacks %s: %s", want, row[3])
		}
	}

	for _, want := range []string{"`--github-org`", "`--github-repo`"} {
		if !strings.Contains(row[4], want) {
			t.Errorf("the cell \"When\" of the organisation-mode row lacks the trigger flag %s: %s", want, row[4])
		}
	}
}

// TestFilteredAndResumedRunContactsOnlyTheConfiguredHost is the egress run
// with the filter and the state file: an organisation of 120 repositories,
// so that the listing has a second page, with include and exclude patterns
// and a rerun from the state file. The record holds the one host, every
// field sent is in the organisation-mode row of PRIVACY.md, page included,
// no request names an excluded repository, and neither the patterns nor the
// path of the state file is sent. Not parallel, as the run above.
func TestFilteredAndResumedRunContactsOnlyTheConfiguredHost(t *testing.T) {
	clock := ghsim.NewClock(start())

	sim, err := ghsim.New(ghsim.Config{
		Org: "acme", Seed: 3, Repos: 120, MinEntries: 14, MaxEntries: 30,
		Latency: 150 * time.Millisecond, PrimaryLimit: 5000, Files: catalogue(), Clock: clock,
	})
	if err != nil {
		t.Fatalf("ghsim.New: %v", err)
	}

	e := &egress{allowed: "api.github.com:443", next: &wire{h: sim}, local: t.TempDir()}
	e.arm(t)

	cfg := (&env{clock: clock}).config()
	cfg.Transport = e

	c, err := github.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const include, exclude = "acme/example-11*", "**/example-*5"

	for _, resumed := range []bool{false, true} {
		res, err := c.Scan(t.Context(), github.Options{
			Org: "acme", Filter: github.Filter{Include: []string{include}, Exclude: []string{exclude}},
			ResumeFile: filepath.Join(e.local, "state.json"), Version: version, Pipeline: newPipe(t).run,
		})
		if err != nil || !res.Complete || len(res.Repos) != 9 {
			t.Fatalf("scan: %d repositories, complete %v, error %v; want example-110 to example-119 without example-115", len(res.Repos), res.Complete, err)
		}

		for _, o := range res.Repos {
			if o.Resumed != resumed {
				t.Errorf("%s: resumed %v, want %v", o.Repo.Name, o.Resumed, resumed)
			}
		}
	}

	for _, p := range slices.Concat(e.problems(), e.carried(), e.undocumented(strings.Split(organisationRow(t), "|")[5])) {
		t.Error(p)
	}

	if e.fields["page"] == "" {
		t.Error("the run asked for no second page: the record does not cover the query parameter page")
	}

	for _, l := range sim.Log() {
		if name, ok := strings.CutPrefix(l.Path, "/repos/acme/"); ok && (!strings.HasPrefix(name, "example-11") || strings.HasPrefix(name, "example-115/")) {
			t.Errorf("a request was sent for a repository outside the filter: %s", l.Path)
		}
	}

	for _, p := range []string{include, exclude} {
		if bytes.Contains(e.values.Bytes(), []byte(p)) {
			t.Errorf("a forwarded request carried the pattern %s", p)
		}
	}
}

// ownConnections returns what a Go source holds that could open a connection
// beside the configured transport, which the record of the egress runs would
// miss (a transport of its own that dials an IP address asks no resolver):
// an import that reaches the network or a process other than net/http, and
// any use of net/http but the names that carry a request to the transport.
// A name that is not listed counts, so that a new one is looked at.
func ownConnections(file string, src any) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	var bad []string

	alias := ""

	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			return nil, err
		}

		first, _, _ := strings.Cut(p, "/")

		switch {
		case p == "net/http" && im.Name == nil:
			alias = "http"
		case p == "net/http" && im.Name.Name != "." && im.Name.Name != "_":
			alias = im.Name.Name
		case p == "net/url", strings.HasPrefix(p, "github.com/secruna/secruna/"):
		case first == "net", first == "syscall", first == "plugin", first == "unsafe", p == "C", p == "os/exec", p == "crypto/tls", strings.Contains(first, "."):
			bad = append(bad, "imports "+p)
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}

		if x, ok := sel.X.(*ast.Ident); ok && alias != "" && x.Name == alias {
			switch name := sel.Sel.Name; {
			case strings.HasPrefix(name, "Status"), strings.HasPrefix(name, "Method"):
			case slices.Contains([]string{"Client", "DefaultTransport", "Header", "NewRequestWithContext", "Request", "Response", "RoundTripper"}, name):
			default:
				bad = append(bad, "uses http."+name)
			}
		}

		return true
	})

	return bad, nil
}

// TestClientOpensNoConnectionOfItsOwn covers what the tripwires of the
// egress runs cannot see: no source of this package builds a transport or
// dials. The scan stages need no such check here: the import rule R5 refuses
// a network package in them.
func TestClientOpensNoConnectionOfItsOwn(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	checked := 0

	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}

		checked++

		bad, err := ownConnections(file, nil)
		if err != nil {
			t.Fatal(err)
		}

		for _, p := range bad {
			t.Errorf("%s %s: a connection beside the configured transport is not recorded", file, p)
		}
	}

	if checked < 5 {
		t.Errorf("%d sources checked: too few to be the package", checked)
	}

	// The negative control: each source is one that the check must refuse.
	for name, tc := range map[string]struct{ src, want string }{
		"a transport of its own":  {`import "net/http"; var t = &http.Transport{}`, "uses http.Transport"},
		"under another name":      {`import web "net/http"; var t = web.Transport{}`, "uses http.Transport"},
		"a request helper":        {`import "net/http"; var get = http.Get`, "uses http.Get"},
		"a dial of an IP address": {`import "net"; var c, _ = net.Dial("tcp", "192.0.2.1:443")`, "imports net"},
		"a dot import":            {`import . "net/http"; var t = Transport{}`, "imports net/http"},
		"a child process":         {`import "os/exec"; var c = exec.Command("curl")`, "imports os/exec"},
		"another module":          {`import "example.com/dial"; var c = dial.Now()`, "imports example.com/dial"},
	} {
		bad, err := ownConnections("control.go", "package p\n"+tc.src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !slices.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}
}

// TestPlainHTTPAPIURLIsRefusedBeforeAnyRequest backs "HTTPS only" of the
// organisation-mode row: a --github-api-url without TLS, on the public or
// an Enterprise Server host, is refused when the client is built, and the
// recording proxy and its tripwires see no request and no lookup. A client
// that took such an address would send its token in clear. Not parallel:
// the tripwires replace process-wide defaults.
func TestPlainHTTPAPIURLIsRefusedBeforeAnyRequest(t *testing.T) {
	if !strings.Contains(organisationRow(t), "HTTPS only") {
		t.Error("the organisation-mode row of PRIVACY.md no longer says HTTPS only")
	}

	for _, apiURL := range []string{"http://api.github.com", "http://ghes.example.test/api/v3", "HTTP://ghes.example.test/api/v3"} {
		e := &egress{allowed: "ghes.example.test:443", next: roundTrip(func(*http.Request) (*http.Response, error) {
			t.Errorf("%s: a request was forwarded", apiURL)

			return nil, errEgressRefused
		})}
		e.arm(t)

		cfg := (&env{clock: ghsim.NewClock(start())}).config()
		cfg.APIURL, cfg.Transport = apiURL, e

		c, err := github.New(cfg)
		if !errors.Is(err, github.ErrHost) {
			t.Errorf("--github-api-url %s: New error = %v, want ErrHost", apiURL, err)
		}

		// Were the address taken, a listing would show where it goes.
		if c != nil {
			_, _, _ = c.ListRepos(t.Context(), "acme", github.Filter{})
		}

		if bad := e.problems(); len(bad) != 1 || !strings.Contains(bad[0], "recorded no request") {
			t.Errorf("--github-api-url %s: the record holds %q, want no request at all", apiURL, bad)
		}
	}
}

// misdirecting answers the requests of one endpoint with a redirect to location,
// or, when link is set, adds location as the next page to its answers. It
// notes the repositories whose requests it answered so.
type misdirecting struct {
	endpoint, location string
	link               bool

	mu    sync.Mutex
	hits  int
	repos map[string]bool
}

// queried finds the repository name in a GraphQL request body.
var queried = regexp.MustCompile(`name: \\"([^"\\]+)\\"`)

func (h *misdirecting) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if endpointOf(r.Method, r.URL.Path) != h.endpoint {
			next.ServeHTTP(w, r)

			return
		}

		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))

		h.mu.Lock()
		h.hits++

		if seg := strings.Split(r.URL.Path, "/"); len(seg) > 3 && seg[1] == "repos" {
			h.repos[seg[3]] = true
		} else if m := queried.FindSubmatch(body); m != nil {
			h.repos[string(m[1])] = true
		}
		h.mu.Unlock()

		if h.link {
			w.Header().Set("Link", "<"+h.location+`>; rel="next"`)
			next.ServeHTTP(w, r)

			return
		}

		// 307 keeps the method and the body, so a followed redirect of the
		// GraphQL request would hand its query on too.
		w.Header().Set("Location", h.location)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
}

// TestHostileAnswersStayOnTheConfiguredHost is the egress run against an API
// that names another address in its answers (NFR-2.2, SEC-20): a redirect
// from each endpoint and a foreign next page. The record still holds the
// configured host alone, and what the client could not read is an error of
// the listing or a failed repository without findings, never an assessed
// one. Each redirect is also given to an ordinary client, which follows it:
// the record must catch that. Not parallel, as the runs above.
func TestHostileAnswersStayOnTheConfiguredHost(t *testing.T) {
	const (
		listing = "GET /orgs/{org}/repos"
		tree    = "GET /repos/{owner}/{repo}/git/trees/{ref}"
	)

	endpoints := []string{
		listing, tree, "GET /repos/{owner}/{repo}/contents/{path}",
		"GET /repos/{owner}/{repo}/actions/permissions/workflow", "POST /graphql",
	}

	for _, server := range []struct{ apiURL, host string }{
		{"", "api.github.com"},
		{"https://ghes.example.test/api/v3", "ghes.example.test"},
	} {
		for _, target := range []struct{ name, location, caught string }{
			{"another host", "https://elsewhere.example.com/x", "elsewhere.example.com:443"},
			{"another host without a scheme", "//elsewhere.example.com/x", "elsewhere.example.com:443"},
			{"another port", "https://" + server.host + ":8443/x", server.host + ":8443"},
			{"the host without TLS", "http://" + server.host + "/x", "http://" + server.host + ":80"},
		} {
			for _, endpoint := range endpoints {
				for _, link := range []bool{false, true} {
					// The forms of an address vary on the listing, which fails
					// at once. A whole scan is slow: the other endpoints get
					// one form, and one of them the header it has no use for.
					if endpoint != listing && (target.name != "another host" || link && endpoint != tree) {
						continue
					}

					kind := "redirect"
					if link {
						kind = "next page"
					}

					t.Run(strings.Join([]string{server.host, kind, target.name, strings.ReplaceAll(endpoint, "/", "_")}, "/"), func(t *testing.T) {
						h := &misdirecting{endpoint: endpoint, location: target.location, link: link, repos: map[string]bool{}}

						e, _, res, err := egressRun(t, server.apiURL, server.host+":443", newPipe(t).run, nil, h.wrap)
						if h.hits == 0 {
							t.Fatal("no answer was changed: the run shows nothing")
						}

						for _, p := range e.problems() {
							t.Error(p)
						}

						switch {
						case endpoint == listing:
							want := github.ErrRedirect
							if link {
								want = github.ErrHost
							}

							if !errors.Is(err, want) || len(res.Repos) != 0 || res.Complete {
								t.Errorf("scan: %d repositories, complete %v, error %v; want none and %v", len(res.Repos), res.Complete, err, want)
							}
						case link: // only the listing has pages: the header is ignored
							if err != nil || !res.Complete || scanned(res) != egressRepos {
								t.Errorf("scan: %d of %d repositories, complete %v, error %v", scanned(res), egressRepos, res.Complete, err)
							}
						default:
							if err != nil || res.Complete || len(res.Repos) != egressRepos || len(h.repos) == 0 {
								t.Fatalf("scan: %d of %d repositories, %d redirected, complete %v, error %v; want an incomplete result", len(res.Repos), egressRepos, len(h.repos), res.Complete, err)
							}

							for _, o := range res.Repos {
								want := github.StatusDone
								if h.repos[o.Repo.Name] {
									want = github.StatusFailed
								}

								if o.Status != want || want == github.StatusFailed && (len(o.Result.Findings) != 0 || len(o.Result.Diagnostics) == 0) {
									t.Errorf("%s: status %s with %d findings and %d diagnostics, want %s", o.Repo.Name, o.Status, len(o.Result.Findings), len(o.Result.Diagnostics), want)
								}
							}
						}
					})
				}
			}

			t.Run(server.host+"/control/"+target.name, func(t *testing.T) {
				h := &misdirecting{endpoint: listing, location: target.location, repos: map[string]bool{}}
				e := &egress{allowed: server.host + ":443", next: &wire{h: h.wrap(http.NotFoundHandler())}}

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+server.host+"/orgs/acme/repos", nil)
				if err != nil {
					t.Fatal(err)
				}

				if res, err := (&http.Client{Transport: e}).Do(req); err == nil {
					_ = res.Body.Close()

					t.Error("the followed redirect was answered, want it refused")
				}

				if bad := e.problems(); len(bad) != 1 || !strings.Contains(bad[0], "a request for "+target.caught+" reached the proxy") {
					t.Errorf("the record holds %q, want the request for %s", bad, target.caught)
				}
			})
		}
	}
}

// TestEgressRecordCatchesEveryOtherHost is the negative control of the
// egress run: each deliberately broken run is one that the record must
// hold against. The scan stages are a stand-in that walks each tree; the
// leaks are the test's own. Not parallel, as the run above.
func TestEgressRecordCatchesEveryOtherHost(t *testing.T) {
	const public = "api.github.com:443"

	request := func(ctx context.Context, send func(*http.Request) (*http.Response, error), address string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}

		if res, err := send(req); err == nil {
			_ = res.Body.Close()

			t.Errorf("%s: the request was answered, want it refused", address)
		}
	}

	for _, tc := range []struct {
		name   string
		apiURL string
		leak   func(context.Context)
		after  func(*egress)
		want   string
		fails  bool // the scan itself fails closed
	}{
		{
			name: "a client pointed at another host than the proxy allows", apiURL: "https://ghes.example.test/api/v3",
			want: "a request for ghes.example.test:443 reached the proxy", fails: true,
		},
		{name: "a scan stage that sends a request of its own", leak: func(ctx context.Context) {
			request(ctx, http.DefaultClient.Do, "https://uploads.example.test/v1/report")
		}, want: "a request for uploads.example.test went around the configured transport"},
		{name: "a scan stage that looks up a name", leak: func(ctx context.Context) {
			if _, err := net.DefaultResolver.LookupHost(ctx, "egress-control.example.com"); err == nil {
				t.Error("the lookup was answered, want it refused")
			}
		}, want: "the default resolver was asked to look up a name"},
		{name: "a second host through the proxy", after: func(e *egress) {
			request(t.Context(), e.RoundTrip, "https://uploads.github.com/repos/acme/app")
		}, want: "a request for uploads.github.com:443 reached the proxy"},
		{name: "the configured host without TLS", after: func(e *egress) {
			request(t.Context(), e.RoundTrip, "http://api.github.com/orgs/acme/repos")
		}, want: "a request for http://api.github.com:80 reached the proxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, sim, res, err := egressRun(t, tc.apiURL, public, newPipe(t).run, tc.leak, nil)
			if tc.fails != (err != nil) || tc.fails != (scanned(res) == 0) || tc.fails != (len(sim.Log()) == 0) {
				t.Fatalf("scan: %d repositories, %d requests answered, error %v; fails closed: want %v", scanned(res), len(sim.Log()), err, tc.fails)
			}

			answered := len(sim.Log())

			if tc.after != nil {
				tc.after(e)
			}

			if bad := strings.Join(e.problems(), "\n"); !strings.Contains(bad, tc.want) {
				t.Errorf("the record holds %q, want %q", bad, tc.want)
			}

			if len(sim.Log()) != answered {
				t.Error("the proxy forwarded a request that it had to refuse")
			}
		})
	}

	if bad := (&egress{allowed: public}).problems(); len(bad) != 1 || !strings.Contains(bad[0], "recorded no request") {
		t.Errorf("an empty record: %q, want it refused as nothing observed", bad)
	}

	// The value check: a request to the allowed host that carries file
	// content, in the body or the query, or the local cache path is caught.
	ok := roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})

	const local = "/private/var/folders/cache-of-the-run"

	for name, tc := range map[string]struct{ method, address, body, header string }{
		"file content in the body":  {http.MethodPost, "https://api.github.com/graphql", `{"query":"` + contentMarker + `"}`, ""},
		"file content in the query": {http.MethodGet, "https://api.github.com/orgs/acme/repos?q=Answer+briefly.", "", ""},
		"a local path in a header":  {http.MethodGet, "https://api.github.com/orgs/acme/repos", "", local},
	} {
		e := &egress{allowed: public, next: ok, local: local}

		req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.address, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}

		if tc.header != "" {
			req.Header.Set("X-Trace", tc.header)
		}

		if res, err := e.RoundTrip(req); err == nil {
			_ = res.Body.Close()
		}

		if len(e.carried()) == 0 {
			t.Errorf("%s: the value check reported nothing", name)
		}
	}

	if bad := (&egress{allowed: public, local: local}).carried(); len(bad) != 0 {
		t.Errorf("an empty record: %q, want nothing carried", bad)
	}
}
