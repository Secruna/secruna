// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// errEgressRefused is the answer of the recorder for a host without a fixture server and of the
// tripwires: nothing is forwarded and nothing is dialled.
var errEgressRefused = errors.New("egress test: refused, not forwarded")

// egressRecorder stands where the recording proxy of the egress gate stands for a traced binary:
// between the introspection client and the network. It notes the authority of every request as a
// CONNECT line names it, hands a request for a host with a fixture server to that server in
// memory, and refuses every other one. Its tripwires record what goes around the configured
// transport.
type egressRecorder struct {
	next   http.RoundTripper // the in-memory fixture servers
	served map[string]bool   // authorities that have a fixture server

	mu      sync.Mutex
	hosts   []string          // the authority of every request that reached the recorder
	stray   []string          // the host of every request sent through http.DefaultTransport
	lookups int               // connections the default resolver asked for
	sent    map[string]string // what the requests carried, by name: request line, JSON-RPC method, parameter, header
	values  []string          // what the requests carried, by value: every header value and every leaf of params
}

// leafValues appends "where=value" for every string, number and boolean under v, where is the
// dotted path of object keys; array elements keep the path of the array.
func leafValues(where string, v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			leafValues(where+"."+k, x[k], out)
		}
	case []any:
		for _, y := range x {
			leafValues(where, y, out)
		}
	case nil:
	default:
		*out = append(*out, fmt.Sprintf("%s=%v", where, x))
	}
}

// authorityOf is host:port of an address; an address that is not https keeps its scheme.
func authorityOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	if a := net.JoinHostPort(u.Hostname(), port); u.Scheme == "https" {
		return a
	}

	return u.Scheme + "://" + net.JoinHostPort(u.Hostname(), port)
}

// RoundTrip implements http.RoundTripper.
func (e *egressRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	a := authorityOf(r.URL)

	var msg struct {
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params"`
	}

	e.mu.Lock()
	e.hosts = append(e.hosts, a)
	if e.sent == nil {
		e.sent = map[string]string{}
	}
	line := r.Method
	if r.Method == http.MethodGet {
		line += " " + r.URL.Path
	}
	e.sent[line] = "request"
	for name, vs := range r.Header {
		e.sent[name] = "header"
		for _, v := range vs {
			e.values = append(e.values, "header "+name+"="+v)
		}
	}
	for name, vs := range r.URL.Query() {
		for _, v := range vs {
			e.values = append(e.values, "query "+name+"="+v)
		}
	}
	if len(body) > 0 {
		if json.Unmarshal(body, &msg) != nil || msg.Method == "" {
			e.sent["a body that is not a JSON-RPC message"] = "body"
		}
		e.sent[msg.Method] = "JSON-RPC method"
		for name, raw := range msg.Params {
			e.sent[name] = "parameter"
			var v any
			if json.Unmarshal(raw, &v) != nil {
				e.values = append(e.values, "params."+name+" is not JSON")
			}
			leafValues("params."+name, v, &e.values)
		}
	}
	forward := e.served[a]
	e.mu.Unlock()

	if !forward {
		return nil, errEgressRefused
	}
	out := r.Clone(r.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))

	return e.next.RoundTrip(out)
}

// arm replaces, until the test ends, the two ways around the configured transport that the
// standard library offers: http.DefaultTransport, which http.Get and a client without a
// transport use, and net.DefaultResolver, which every dial of a host name asks. Both record
// and refuse. A test that arms them does not run in parallel with others: arm panics in a
// parallel test.
func (e *egressRecorder) arm(t *testing.T) {
	t.Helper()
	t.Setenv("SECRUNA_TEST_TRIPWIRES", "1") // nothing reads it: Setenv panics in a parallel test

	transport, resolver := http.DefaultTransport, net.DefaultResolver
	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = transport, resolver })

	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// recorded returns the set of recorded authorities, sorted.
func (e *egressRecorder) recorded() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	return slices.Compact(slices.Sorted(slices.Values(e.hosts)))
}

// problems returns what the record holds against the rule that only the allowed authorities are
// contacted: a recorded authority outside the set, a request around the recorder, a name looked
// up. With a non-empty allowed set a record without a request never holds: nothing was observed.
func (e *egressRecorder) problems(allowed []string) []string {
	var bad []string

	set := e.recorded()
	if len(set) == 0 && len(allowed) > 0 {
		bad = append(bad, "the recorder saw no request: nothing was observed")
	}
	for _, h := range set {
		if !slices.Contains(allowed, h) {
			bad = append(bad, fmt.Sprintf("a request for %s reached the recorder; allowed: %s", h, strings.Join(allowed, ", ")))
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, h := range slices.Compact(slices.Sorted(slices.Values(e.stray))) {
		bad = append(bad, fmt.Sprintf("a request for %s went around the configured transport", h))
	}
	if e.lookups > 0 {
		bad = append(bad, fmt.Sprintf("the default resolver was asked to look up a name (%d connections to a name server)", e.lookups))
	}

	return bad
}

// sentValues is every value that the introspection client may send to a selected server of
// egressInventory, as "where=value": the fixed header values, the protocol versions, the client
// name and the version of the run, the session id and the cursor that the fixture servers hand
// out. A value outside it (a local path, file content, a credential, a new key under _meta) is
// not in the --mcp-introspect row of PRIVACY.md.
func sentValues() []string {
	meta := "params._meta." + mcp.MetaKeyClientInfo
	vs := []string{
		"header Accept=application/json, text/event-stream", "header Content-Type=application/json", "header Mcp-Session-Id=s1",
		"header Mcp-Protocol-Version=" + modernVersion, "header Mcp-Protocol-Version=" + legacyVersion,
		meta + ".name=secruna", meta + ".version=0.0.0-test", "params._meta." + mcp.MetaKeyProtocolVersion + "=" + modernVersion,
		"params.clientInfo.name=secruna", "params.clientInfo.version=0.0.0-test", "params.protocolVersion=" + legacyVersion,
		"params.cursor=1",
	}
	for _, m := range []string{"server/discover", "initialize", "notifications/initialized", "tools/list"} {
		vs = append(vs, "header Mcp-Method="+m)
	}

	return vs
}

// valueProblems returns every recorded value that sentValues does not list. A record without a
// value never holds: nothing was observed.
func (e *egressRecorder) valueProblems() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.values) == 0 {
		return []string{"no header or parameter value was recorded: nothing was observed"}
	}
	var bad []string
	for _, v := range slices.Compact(slices.Sorted(slices.Values(e.values))) {
		if !slices.Contains(sentValues(), v) {
			bad = append(bad, fmt.Sprintf("the value %q was sent; the --mcp-introspect row of PRIVACY.md does not cover it", v))
		}
	}

	return bad
}

// hostMux serves each fixture server under its own host name.
type hostMux map[string]http.Handler

func (m hostMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h, ok := m[r.Host]; ok {
		h.ServeHTTP(w, r)

		return
	}
	w.WriteHeader(http.StatusBadGateway)
}

// egressInventory is the inventory of the egress runs: four selected remote servers on four
// hosts (one answers server/discover, one the older handshake with a session, one redirects
// to another host, one answers 401 without a challenge), one remote server that is not selected,
// one stdio server and one server without TLS. Every host named anywhere has a fixture server,
// so a request that the client should not send would be answered, and recorded.
func egressInventory(leak func()) (hostMux, []Target, []string) {
	redirect := &fixture{intercept: func(w http.ResponseWriter, _ *http.Request, _ rpcMsg) bool {
		w.Header().Set("Location", "https://elsewhere.example.net/mcp")
		w.WriteHeader(http.StatusTemporaryRedirect)

		return true
	}}
	locked := &fixture{intercept: func(w http.ResponseWriter, r *http.Request, _ rpcMsg) bool {
		w.WriteHeader(map[bool]int{true: http.StatusUnauthorized, false: http.StatusNotFound}[r.Method == http.MethodPost])

		return true
	}}
	docs := &fixture{modern: true, pages: [][]string{{tool("search", "Search the documents.")}, {tool("fetch", "Fetch one.")}}}
	// Once only: a leak that itself sends tools/list to this server would otherwise leak again,
	// without end, until the time limit of the server.
	var leaked atomic.Bool
	docs.intercept = func(_ http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
		if leak != nil && m.Method == "tools/list" && leaked.CompareAndSwap(false, true) {
			leak()
		}

		return false
	}
	other := func() *fixture { return &fixture{modern: true, pages: [][]string{{tool("x", "y")}}} }

	mux := hostMux{
		"mcp-a.example.com":      docs,
		"mcp-b.example.com":      &fixture{session: "s1", pages: [][]string{{tool("list", "List.")}}},
		"mcp-c.example.com":      redirect,
		"mcp-d.example.com":      locked,
		"elsewhere.example.net":  other(),
		"unselected.example.org": other(),
		"mcp-e.example.com":      other(),
	}
	target := func(name, transport, address string) Target {
		return Target{Name: name, LaunchID: "sl1:" + name, Transport: transport, Scope: "project", URL: address}
	}
	servers := []Target{
		target("docs", "http", "https://mcp-a.example.com/mcp"),
		target("issues", "http", "https://mcp-b.example.com/mcp"),
		target("moved", "http", "https://mcp-c.example.com/mcp"),
		target("locked", "http", "https://mcp-d.example.com/mcp"),
		target("unselected", "http", "https://unselected.example.org/mcp"),
		target("local", "stdio", ""),
		target("plain", "http", "http://mcp-e.example.com/mcp"),
	}

	return mux, servers, []string{"docs", "issues", "moved", "locked", "local", "plain"}
}

// egressRun runs --mcp-introspect over the inventory behind the recorder.
func egressRun(t *testing.T, leak func(*egressRecorder)) (*egressRecorder, Result) {
	t.Helper()

	e := &egressRecorder{served: map[string]bool{}}
	mux, servers, selected := egressInventory(func() {
		if leak != nil {
			leak(e)
		}
	})
	for host := range mux {
		e.served[host+":443"] = true
	}
	e.next = serve(t, mux)
	e.arm(t)

	return e, Run(t.Context(), Options{Enabled: true, Select: selected, Servers: servers, Transport: e, ClientVersion: "0.0.0-test"})
}

// selectedHosts are the hosts of the selected remote servers of egressInventory: the row
// "--mcp-introspect" of the switch table of the design allows "the servers' hosts" and no other.
func selectedHosts() []string {
	return []string{"mcp-a.example.com", "mcp-b.example.com", "mcp-c.example.com", "mcp-d.example.com"}
}

func withPort(hosts []string) []string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h + ":443"
	}

	return out
}

// privacyRow returns the cells of the row of the host table of PRIVACY.md whose command cell is
// exactly command.
func privacyRow(t *testing.T, command string) []string {
	t.Helper()

	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(doc), "\n") {
		if cols := strings.Split(line, "|"); len(cols) == 7 && strings.TrimSpace(cols[2]) == command {
			return cols
		}
	}
	t.Fatalf("PRIVACY.md has no host row for %s", command)

	return nil
}

// TestIntrospectionContactsOnlyTheSelectedServers is the egress run of --mcp-introspect
// (NFR-0.1): introspection of the inventory behind the recorder records exactly the hosts of the
// selected remote servers. The host a server redirects to, the host of a server that is not
// selected and the host of a server without TLS are not contacted, although each would answer;
// no request goes around the recorder and no name is looked up. The recorded set is the set
// the result reports for run.network_hosts. Everything the requests carry (request lines,
// JSON-RPC methods, parameters, headers) is named in the introspection row of PRIVACY.md. The
// binary has no --mcp-introspect flag yet: the run starts the client that the flag will start,
// in process, and no binary is traced. Not parallel: the tripwires replace
// http.DefaultTransport and net.DefaultResolver.
func TestIntrospectionContactsOnlyTheSelectedServers(t *testing.T) {
	e, res := egressRun(t, nil)

	for _, p := range e.problems(withPort(selectedHosts())) {
		t.Error(p)
	}
	// Not vacuous: every selected remote server was contacted, and two listings are complete.
	if diff := cmp.Diff(withPort(selectedHosts()), e.recorded()); diff != "" {
		t.Errorf("recorded hosts (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(selectedHosts(), res.NetworkHosts); diff != "" {
		t.Errorf("hosts reported for run.network_hosts (-want +got):\n%s", diff)
	}
	var got []string
	for _, s := range res.Servers {
		got = append(got, s.Name+": "+s.Listing())
	}
	want := []string{
		"docs: introspected", "issues: introspected",
		"moved: introspection failed (" + DetailRedirect + ")", "locked: introspection failed (" + DetailAuthRequired + ")",
		"local: not introspected (" + DetailNeedsAllowExec + ")", "plain: not introspected (" + DetailNeedsHTTPS + ")",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("servers (-want +got):\n%s", diff)
	}

	row := privacyRow(t, "`secruna scan --mcp-introspect`")
	e.mu.Lock()
	sent := maps.Clone(e.sent)
	e.mu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(sent)) {
		if !strings.Contains(row[5], "`"+name+"`") {
			t.Errorf("the %s %s was sent and is not named in the cell \"Fields sent\" of the --mcp-introspect row of PRIVACY.md", sent[name], name)
		}
	}
	for _, p := range e.valueProblems() {
		t.Error(p)
	}
	if len(sent) < 8 {
		t.Errorf("only %d kinds of field were recorded: %v", len(sent), sent)
	}
	t.Logf("egress v0.2: --mcp-introspect: recorded hosts %s; allowed: the hosts of the selected servers", strings.Join(e.recorded(), ", "))
	t.Logf("egress v0.2: --mcp-introspect: sent %s", strings.Join(slices.Sorted(maps.Keys(sent)), ", "))
}

// sandboxProblems returns what the programs started for --allow-exec hold against the design:
// only the container runtime is started, only to run or kill a container, and every container
// has exactly one --network option, none, or bridge when --sandbox-network bridge was given.
func sandboxProblems(calls [][]string, runtime string, bridge bool) []string {
	var bad []string
	for _, c := range calls {
		switch {
		case len(c) < 2 || c[0] != runtime:
			bad = append(bad, fmt.Sprintf("a program other than the container runtime was started: %v", c))
		case c[1] == "kill":
		case c[1] != "run":
			bad = append(bad, fmt.Sprintf("the runtime was started for something other than run or kill: %v", c[:2]))
		default:
			var networks []string
			for i, a := range c {
				if a == "--network" && i+1 < len(c) {
					networks = append(networks, c[i+1])
				} else if v, ok := strings.CutPrefix(a, "--network="); ok || a == "--net" || strings.HasPrefix(a, "--net=") {
					networks = append(networks, "written as "+a+v)
				}
			}
			if len(networks) != 1 || networks[0] != "none" && (networks[0] != "bridge" || !bridge) {
				bad = append(bad, fmt.Sprintf("a container was started with the networks %q; want none, or bridge only with --sandbox-network bridge", networks))
			}
		}
	}

	return bad
}

// stdioEgressRun runs --mcp-introspect --allow-exec over two stdio servers, one with its own
// image and one started by a package launcher, with the given --sandbox-network.
func stdioEgressRun(t *testing.T, e *egressRecorder, network string) (*fakeHost, StdioResult) {
	t.Helper()

	own := stdioTarget(t, "docker", "run", "-i", "--rm", "--network", "host", "registry.example.com/acme/files:1.0")
	own.Name = "files"
	launched := stdioTarget(t, "npx", "-y", "@acme/server@1.2.3")
	launched.Name = "launched"

	// The remote half of the run sees the same servers as stdio entries and contacts nothing.
	res := Run(t.Context(), Options{Enabled: true, AllowExec: true, Transport: e, Servers: []Target{
		{Name: own.Name, LaunchID: own.LaunchID, Transport: "stdio"}, {Name: launched.Name, LaunchID: launched.LaunchID, Transport: "stdio"},
	}})
	if len(res.NetworkHosts) != 0 {
		t.Errorf("network hosts of the remote half: %v", res.NetworkHosts)
	}

	h := &fakeHost{}
	o := stdioOptions(h, own, launched)
	o.Network = network
	out, err := RunStdio(t.Context(), o)
	if err != nil {
		t.Fatalf("RunStdio: %v", err)
	}

	return h, out
}

// TestAllowExecOpensNoConnectionFromScan is the egress run of --mcp-introspect --allow-exec
// (NFR-0.1, NFR-2.3): the introspection of stdio servers sends no request, looks up no name and
// starts only the container runtime. Every container has --network none; with
// --sandbox-network bridge the server of a package launcher gets the bridge network, the
// server with its own image keeps none, and the flag is reported for run.flags. A --network
// option of the configuration is never applied. The container runtime is a stand-in: no
// container starts and no registry is reached, so what a real runtime pulls is not observed
// here. Not parallel: the tripwires replace http.DefaultTransport and net.DefaultResolver.
func TestAllowExecOpensNoConnectionFromScan(t *testing.T) {
	for _, tc := range []struct {
		network string
		runs    []string // image and network of each container, in order
		flags   []string
		servers []string
	}{
		{
			"",
			[]string{"registry.example.com/acme/files:1.0 none"},
			[]string{},
			[]string{"files: introspected", "launched: not introspected (" + DetailNeedsNetwork + ")"},
		},
		{
			"bridge",
			[]string{"registry.example.com/acme/files:1.0 none", pinnedNode + " bridge"},
			[]string{"--sandbox-network=bridge"},
			[]string{"files: introspected", "launched: introspected"},
		},
	} {
		t.Run("sandbox network "+tc.network, func(t *testing.T) {
			e := &egressRecorder{}
			e.arm(t)
			h, res := stdioEgressRun(t, e, tc.network)

			for _, p := range e.problems(nil) {
				t.Error(p)
			}
			calls := h.recorded()
			for _, p := range sandboxProblems(calls, "/usr/bin/docker", tc.network == "bridge") {
				t.Error(p)
			}

			var runs, servers []string
			for _, c := range calls {
				if len(c) > 5 && c[1] == "run" {
					runs = append(runs, c[slices.Index(c, "--name")+2]+" "+c[slices.Index(c, "--network")+1])
				}
			}
			for _, s := range res.Servers {
				servers = append(servers, s.Name+": "+s.Listing())
			}
			if diff := cmp.Diff(tc.runs, runs); diff != "" {
				t.Errorf("containers (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.servers, servers); diff != "" {
				t.Errorf("servers (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.flags, res.Flags); diff != "" {
				t.Errorf("flags (-want +got):\n%s", diff)
			}
			for _, x := range res.Executed {
				if !strings.HasPrefix(x, "/usr/bin/docker ") {
					t.Errorf("executed %q: not the container runtime", x)
				}
			}
			t.Logf("egress v0.2: --mcp-introspect --allow-exec --sandbox-network %q: recorded hosts none; containers: %s",
				tc.network, strings.Join(runs, "; "))
		})
	}
}

// TestTripwiresRefuseAParallelTest: arm replaces process-wide values, so a parallel test that
// calls it panics before anything is replaced.
func TestTripwiresRefuseAParallelTest(t *testing.T) {
	t.Parallel()

	transport, resolver := http.DefaultTransport, net.DefaultResolver
	defer func() {
		if recover() == nil {
			t.Error("the tripwires were set in a parallel test")
		}
		if http.DefaultTransport != transport || net.DefaultResolver != resolver {
			t.Error("the tripwires replaced a process-wide value before the refusal")
		}
	}()
	(&egressRecorder{}).arm(t)
}

// TestIntrospectionEgressCheckCanFail is the negative control of the two egress runs: a build
// that sends one request to another host through its transport, one that sends a request around
// it, one that looks up a name, a run that contacts nothing, and a container command line with
// another network, without a network option or beside another program are each reported.
func TestIntrospectionEgressCheckCanFail(t *testing.T) {
	get := func(ctx context.Context, rt http.RoundTripper, address string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return
		}
		if resp, err := rt.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
	}

	for name, tc := range map[string]struct {
		leak func(*egressRecorder)
		want string
	}{
		"another host through the transport": {
			func(e *egressRecorder) { get(t.Context(), e, "https://elsewhere.example.net/collect") },
			"a request for elsewhere.example.net:443 reached the recorder",
		},
		"another port of a selected host": {
			func(e *egressRecorder) { get(t.Context(), e, "https://mcp-a.example.com:8443/") },
			"a request for mcp-a.example.com:8443 reached the recorder",
		},
		"a selected host without TLS": {
			func(e *egressRecorder) { get(t.Context(), e, "http://mcp-a.example.com/") },
			"a request for http://mcp-a.example.com:80 reached the recorder",
		},
		"around the transport": {
			func(*egressRecorder) { get(t.Context(), http.DefaultTransport, "https://stray.example.net/") },
			"a request for stray.example.net went around the configured transport",
		},
		"a name looked up": {
			func(*egressRecorder) { _, _ = net.DefaultResolver.LookupHost(t.Context(), "lookup.example.net") },
			"the default resolver was asked to look up a name",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := egressRun(t, tc.leak)
			if bad := strings.Join(e.problems(withPort(selectedHosts())), "\n"); !strings.Contains(bad, tc.want) {
				t.Errorf("the check reported %q, want %q", bad, tc.want)
			}
		})
	}

	t.Run("nothing observed", func(t *testing.T) {
		e := &egressRecorder{}
		if bad := strings.Join(e.problems(withPort(selectedHosts())), "\n"); !strings.Contains(bad, "nothing was observed") {
			t.Errorf("the check reported %q for an empty record", bad)
		}
		if bad := strings.Join(e.valueProblems(), "\n"); !strings.Contains(bad, "nothing was observed") {
			t.Errorf("the value check reported %q for an empty record", bad)
		}
	})

	// A build that sends a value the row does not name to a selected host: the host check
	// passes, the value check must not.
	post := func(header, body string) func(*egressRecorder) {
		return func(e *egressRecorder) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://mcp-a.example.com/mcp", strings.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			if name, value, ok := strings.Cut(header, ": "); ok {
				req.Header.Set(name, value)
			}
			if resp, err := e.RoundTrip(req); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	for name, tc := range map[string]struct {
		leak func(*egressRecorder)
		want string
	}{
		"a local path under _meta": {
			post("", `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"_meta":{"cwd":"/home/alice/project"}}}`),
			`"params._meta.cwd=/home/alice/project"`,
		},
		"file content as the value of an allowed parameter": {
			post("", `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"cursor":"{\"mcpServers\":{}}"}}`),
			`"params.cursor={\"mcpServers\":{}}"`,
		},
		"a nested key under clientInfo": {
			post("", `{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"clientInfo":{"name":"secruna","home":"/home/alice"}}}`),
			`"params.clientInfo.home=/home/alice"`,
		},
		"a credential in an allowed header": {
			post("Mcp-Session-Id: {{secret:github-pat:1}}", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`),
			`"header Mcp-Session-Id={{secret:github-pat:1}}"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := egressRun(t, tc.leak)
			if bad := e.problems(withPort(selectedHosts())); len(bad) != 0 {
				t.Errorf("the host check reported %q; the leak stays on a selected host", bad)
			}
			if bad := strings.Join(e.valueProblems(), "\n"); !strings.Contains(bad, tc.want) {
				t.Errorf("the value check reported %q, want %s", bad, tc.want)
			}
		})
	}

	t.Run("a request during --allow-exec", func(t *testing.T) {
		e := &egressRecorder{}
		e.arm(t)
		stdioEgressRun(t, e, "")
		get(t.Context(), e, "https://registry.example.com/v2/")
		if bad := strings.Join(e.problems(nil), "\n"); !strings.Contains(bad, "a request for registry.example.com:443 reached the recorder") {
			t.Errorf("the check reported %q", bad)
		}
	})

	run := func(args ...string) []string { return append([]string{"/usr/bin/docker", "run"}, args...) }
	for name, tc := range map[string]struct {
		calls  [][]string
		bridge bool
		want   string
	}{
		"host network":            {[][]string{run("--network", "host", "image")}, true, `networks ["host"]`},
		"bridge without the flag": {[][]string{run("--network", "bridge", "image")}, false, `networks ["bridge"]`},
		"no network option":       {[][]string{run("--rm", "image")}, true, "networks []"},
		"two network options":     {[][]string{run("--network", "none", "--network", "bridge", "image")}, true, `networks ["none" "bridge"]`},
		"another spelling":        {[][]string{run("--network", "none", "--network=host", "image")}, true, "written as --network=host"},
		"another program":         {[][]string{{"/usr/bin/curl", "https://example.com/"}}, true, "a program other than the container runtime"},
		"another subcommand":      {[][]string{{"/usr/bin/docker", "pull", "image"}}, true, "something other than run or kill"},
	} {
		if bad := strings.Join(sandboxProblems(tc.calls, "/usr/bin/docker", tc.bridge), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}
	if bad := sandboxProblems([][]string{run("--network", "none", "image"), {"/usr/bin/docker", "kill", "name"}}, "/usr/bin/docker", false); len(bad) != 0 {
		t.Errorf("the documented command lines: %q, want nothing", bad)
	}
}
