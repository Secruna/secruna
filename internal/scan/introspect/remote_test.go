// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secruna/secruna/pkg/mcpid"
)

const (
	fixtureURL   = "https://mcp.example.com/mcp"
	instructions = "Call search first."
)

// rpcMsg is what the fixture reads of a JSON-RPC message.
type rpcMsg struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Cursor string `json:"cursor"`
	} `json:"params"`
}

// request is one entry of the fixture's request log.
type request struct {
	Verb   string
	Method string // JSON-RPC method; "" for a request without a JSON-RPC body
	Host   string
	Path   string
	Header http.Header
}

// fixture is a local MCP server. It answers server/discover when modern is set, and otherwise
// refuses it with legacyDiscover (nil: JSON-RPC "method not found") and serves the
// initialize handshake. tools/list returns one page per element of pages.
type fixture struct {
	modern         bool
	legacyDiscover func(w http.ResponseWriter)
	pages          [][]string // raw tool objects per page
	session        string     // Mcp-Session-Id issued by initialize; "" issues none
	// intercept answers a request itself and returns true, or returns false for the default.
	intercept func(w http.ResponseWriter, r *http.Request, m rpcMsg) bool

	mu  sync.Mutex
	log []request
}

func (f *fixture) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.log)
}

// methods returns the JSON-RPC methods of the request log, in order.
func (f *fixture) methods() []string {
	var out []string
	for _, r := range f.requests() {
		if r.Method != "" {
			out = append(out, r.Method)
		}
	}

	return out
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var m rpcMsg
	_ = json.Unmarshal(body, &m)

	f.mu.Lock()
	f.log = append(f.log, request{Verb: r.Method, Method: m.Method, Host: r.Host, Path: r.URL.Path, Header: r.Header.Clone()})
	f.mu.Unlock()

	if f.intercept != nil && f.intercept(w, r, m) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)

		return
	}

	switch m.Method {
	case "server/discover":
		switch {
		case f.modern:
			rpcResult(w, m.ID, `{"supportedVersions":["2026-07-28","2025-11-25"],"capabilities":{"tools":{}},"instructions":`+
				strconv.Quote(instructions)+`,"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":"1.2.3"}}}`)
		case f.legacyDiscover != nil:
			f.legacyDiscover(w)
		default:
			rpcError(w, m.ID, -32601, "Method not found")
		}
	case "initialize":
		if f.session != "" {
			w.Header().Set("Mcp-Session-Id", f.session)
		}
		rpcResult(w, m.ID, `{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1.2.3"},"instructions":`+
			strconv.Quote(instructions)+`}`)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		page, _ := strconv.Atoi(m.Params.Cursor)
		next := ""
		if page+1 < len(f.pages) {
			next = `,"nextCursor":"` + strconv.Itoa(page+1) + `"`
		}
		rpcResult(w, m.ID, `{"tools":[`+strings.Join(f.pages[page], ",")+`]`+next+`}`)
	default:
		rpcError(w, m.ID, -32601, "Method not found")
	}
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
}

func rpcError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%q}}`, id, code, message)
}

// pipeListener is an in-memory listener: dial hands the server one end of a net.Pipe. No port
// is opened, so the tests need no network.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	client, srv := net.Pipe()
	select {
	case l.conns <- srv:
		return clientEnd{client}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// clientEnd is the client's end of a net.Pipe. crypto/tls allows 5 s for the notification it
// writes when it closes a connection, and sets a write deadline only for that. When a body is
// cut at the byte limit the server is still writing and does not read, and a pipe, unlike a
// socket, has no buffer: the close would wait the 5 s. Here the notification gets no time.
type clientEnd struct{ net.Conn }

func (c clientEnd) SetWriteDeadline(time.Time) error {
	return c.Conn.SetWriteDeadline(time.Unix(1, 0))
}

// serve starts handler behind TLS on an in-memory listener and returns the transport that
// reaches it, whatever host the URL names.
func serve(t *testing.T, handler http.Handler) http.RoundTripper {
	t.Helper()

	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{ReadHeaderTimeout: time.Minute, Handler: handler}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	transport := &http.Transport{
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return ln.dial(ctx) },
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(transport.CloseIdleConnections)

	return transport
}

// tool returns a raw tool object with members that the hashes keep and members they drop.
func tool(name, description string) string {
	return `{"name":` + strconv.Quote(name) + `,"title":"T","description":` + strconv.Quote(description) +
		`,"inputSchema":{"type":"object","properties":{"q":{"type":"string","description":"query"}}}` +
		`,"annotations":{"readOnlyHint":true,"destructiveHint":false,"title":"annotated"},"icons":[{"src":"https://example.com/i.png"}],"_meta":{"x":1}}`
}

func remote(headers map[string]string) Target {
	return Target{Name: "docs", LaunchID: "sl1:de4cghcb09mbxbdtw94n8dgr1g", Transport: "http", Scope: "user", URL: fixtureURL, Headers: headers}
}

// run introspects one remote target against f and returns its result.
func run(t *testing.T, f *fixture, o Options) (Result, ServerRecord) {
	t.Helper()

	return runCtx(t.Context(), t, f, o)
}

func runCtx(ctx context.Context, t *testing.T, f *fixture, o Options) (Result, ServerRecord) {
	t.Helper()

	o.Enabled = true
	o.Transport = serve(t, f)
	if o.Servers == nil {
		o.Servers = []Target{remote(nil)}
	}
	res := Run(ctx, o)
	if len(res.Servers) != 1 {
		t.Fatalf("servers = %d, want 1: %+v", len(res.Servers), res)
	}

	return res, res.Servers[0]
}

func details(res Result) []string {
	var out []string
	for _, d := range res.Diagnostics {
		out = append(out, d.Code+": "+d.Detail)
	}

	return out
}

// TestRecordsSurface: a server that answers server/discover gets the recorded members of
// scan-engine §8.6, with the hashes of pkg/mcpid over the tool objects as received.
func TestRecordsSurface(t *testing.T) {
	t.Parallel()

	search, fetch := tool("search", "Finds pages\u200b quickly"), tool("fetch", "Gets one page")
	f := &fixture{modern: true, pages: [][]string{{search}, {fetch}}}
	res, got := run(t, f, Options{})

	name, version, instr := "fixture", "1.2.3", instructions
	surface, err := mcpid.SurfaceHash(mcpid.SurfaceInput{
		ServerName: &name, ServerVersion: &version, Instructions: &instr,
		Tools: []json.RawMessage{json.RawMessage(search), json.RawMessage(fetch)},
	})
	if err != nil {
		t.Fatal(err)
	}
	length := func(n int) *int { return &n }
	hints := map[string]bool{"readOnlyHint": true, "destructiveHint": false}
	want := ServerRecord{
		Name: "docs", LaunchID: "sl1:de4cghcb09mbxbdtw94n8dgr1g", Status: StatusIntrospected, AuthPosture: "none",
		ProtocolVersion: "2026-07-28", ServerName: "fixture", ServerVersion: "1.2.3",
		InstructionsLength: len(instructions), SurfaceHash: surface.Hash,
		Tools: []Tool{
			{Name: "fetch", ToolHash: surface.ToolHashes["fetch"], DescriptionLength: length(13 + 5), Annotations: hints, AnnotationsTrust: "self_declared", HiddenChars: []string{}},
			{Name: "search", ToolHash: surface.ToolHashes["search"], DescriptionLength: length(20 + 5), Annotations: hints, AnnotationsTrust: "self_declared", HiddenChars: []string{"zero_width"}},
		},
	}
	if diff := cmp.Diff(want, got, cmpopts.IgnoreUnexported(ServerRecord{})); diff != "" {
		t.Errorf("server (-want +got):\n%s", diff)
	}
	if !strings.HasPrefix(got.SurfaceHash, "ss1:") || !strings.HasPrefix(got.Tools[0].ToolHash, "st1:") {
		t.Errorf("hash prefixes: %q, %q", got.SurfaceHash, got.Tools[0].ToolHash)
	}
	if got.Listing() != "introspected" {
		t.Errorf("listing = %q", got.Listing())
	}
	if diff := cmp.Diff([]string{"mcp.example.com"}, res.NetworkHosts); diff != "" {
		t.Errorf("network hosts (-want +got):\n%s", diff)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("diagnostics = %v", res.Diagnostics)
	}
	if diff := cmp.Diff([]string{"server/discover", "tools/list", "tools/list"}, f.methods()); diff != "" {
		t.Errorf("methods (-want +got):\n%s", diff)
	}
	if texts := got.Texts(); len(texts) != 2 || texts[0].Description == nil || *texts[0].Description != "Gets one page" ||
		texts[0].Instructions == nil || *texts[0].Instructions != instructions || texts[0].ToolHash != got.Tools[0].ToolHash {
		t.Errorf("texts kept in memory = %+v", texts)
	}
}

// TestFallsBackToInitialize: a method-not-found or a non-JSON-RPC answer to server/discover
// is followed by initialize, notifications/initialized and tools/list.
func TestFallsBackToInitialize(t *testing.T) {
	t.Parallel()

	cases := map[string]func(w http.ResponseWriter){
		"method not found": nil,
		"plain text 404":   func(w http.ResponseWriter) { http.Error(w, "404 page not found", http.StatusNotFound) },
		"json-rpc error 400": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"Bad Request: Server not initialized"}}`)
		},
		"html 200": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>welcome</html>")
		},
		"not json 200": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "welcome")
		},
	}
	for name, legacy := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{legacyDiscover: legacy, pages: [][]string{{tool("search", "Finds pages")}}, session: "session-1"}
			res, got := run(t, f, Options{})

			if got.Status != StatusIntrospected || got.ProtocolVersion != "2025-06-18" || got.ServerName != "fixture" ||
				got.ServerVersion != "1.2.3" || len(got.Tools) != 1 || got.SurfaceHash == "" {
				t.Errorf("server = %+v, diagnostics %v", got, details(res))
			}
			want := []string{"server/discover", "initialize", "notifications/initialized", "tools/list"}
			if diff := cmp.Diff(want, f.methods()); diff != "" {
				t.Errorf("methods (-want +got):\n%s", diff)
			}
			for _, r := range f.requests() {
				if r.Method == "tools/list" && (r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" || r.Header.Get("Mcp-Session-Id") != "session-1") {
					t.Errorf("tools/list headers: version %q, session %q", r.Header.Get("Mcp-Protocol-Version"), r.Header.Get("Mcp-Session-Id"))
				}
			}
		})
	}
}

// TestAllowedCallsOnly: over both protocols the request log holds only the handshake and
// tools/list (and the DELETE that ends a session the server opened).
func TestAllowedCallsOnly(t *testing.T) {
	t.Parallel()

	allowed := []string{"server/discover", "initialize", "notifications/initialized", "tools/list"}
	for _, modern := range []bool{true, false} {
		t.Run(fmt.Sprintf("modern=%t", modern), func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: modern, pages: [][]string{{tool("a", "x")}, {tool("b", "y")}, {tool("c", "z")}}, session: "session-1"}
			_, got := run(t, f, Options{})
			if got.Status != StatusIntrospected || len(got.Tools) != 3 {
				t.Fatalf("server = %+v", got)
			}
			reqs := f.requests()
			if len(reqs) == 0 {
				t.Fatal("the fixture saw no request")
			}
			for _, r := range reqs {
				switch {
				case r.Verb == http.MethodPost && slices.Contains(allowed, r.Method):
				case r.Verb == http.MethodDelete && r.Method == "" && !modern:
				default:
					t.Errorf("request %s %q is not allowed", r.Verb, r.Method)
				}
				if r.Host != "mcp.example.com" || r.Path != "/mcp" {
					t.Errorf("request to %s%s", r.Host, r.Path)
				}
			}
		})
	}
}

// TestPageLimit: a server with 60 pages is cut at 50 with a diagnostic, and the cut listing
// gets no surface_hash.
func TestPageLimit(t *testing.T) {
	t.Parallel()

	f := &fixture{modern: true}
	for i := range 60 {
		f.pages = append(f.pages, []string{tool("tool-"+strconv.Itoa(i), "x")})
	}
	res, got := run(t, f, Options{})

	if n := len(f.methods()) - 1; n != 50 {
		t.Errorf("tools/list requests = %d, want 50", n)
	}
	if got.Status != StatusTruncated || len(got.Tools) != 50 || got.SurfaceHash != "" || got.Reason != DetailPageLimit {
		t.Errorf("status %q, %d tools, surface %q, reason %q", got.Status, len(got.Tools), got.SurfaceHash, got.Reason)
	}
	if diff := cmp.Diff([]Diagnostic{{Code: CodeFailed, Class: "warning", Server: "docs", Detail: DetailPageLimit}}, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestToolLimit: a listing is cut at 1,000 tools, and a complete listing of exactly 1,000
// tools (or 50 pages) is not.
func TestToolLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		pages, tools int // per page
		want         Status
		diags        []string
	}{
		{"1,200 tools", 4, 300, StatusTruncated, []string{CodeFailed + ": " + DetailToolLimit}},
		{"exactly 1,000 tools", 4, 250, StatusIntrospected, nil},
		{"exactly 50 pages", 50, 20, StatusIntrospected, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true}
			for p := range c.pages {
				var page []string
				for i := range c.tools {
					page = append(page, fmt.Sprintf(`{"name":"tool-%d-%d"}`, p, i))
				}
				f.pages = append(f.pages, page)
			}
			res, got := run(t, f, Options{})

			if got.Status != c.want || len(got.Tools) != 1000 || (got.SurfaceHash != "") != (c.want == StatusIntrospected) {
				t.Errorf("status %q, %d tools, surface %q", got.Status, len(got.Tools), got.SurfaceHash)
			}
			if diff := cmp.Diff(c.diags, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTimeLimit: the limits are those of scan-engine §8.6, and a server that never answers is
// abandoned when the total time is over. The test shortens the total time; the default is 30 s.
func TestTimeLimit(t *testing.T) {
	t.Parallel()

	want := Limits{Connect: 10 * time.Second, Total: 30 * time.Second, Pages: 50, Tools: 1000, Bytes: 8 << 20}
	if diff := cmp.Diff(want, DefaultLimits()); diff != "" {
		t.Errorf("default limits (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(want, Limits{}.withDefaults()); diff != "" {
		t.Errorf("zero limits (-want +got):\n%s", diff)
	}

	for _, hangOn := range []string{"server/discover", "tools/list"} {
		t.Run(hangOn, func(t *testing.T) {
			t.Parallel()

			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			f.intercept = func(_ http.ResponseWriter, r *http.Request, m rpcMsg) bool {
				if m.Method != hangOn {
					return false
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}

				return true
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			res, got := runCtx(ctx, t, f, Options{Limits: Limits{Total: 300 * time.Millisecond}})
			if ctx.Err() != nil {
				t.Fatal("the server was not abandoned at the time limit")
			}
			if got.Status != StatusFailed || got.Reason != DetailTimeLimit || len(got.Tools) != 0 || got.SurfaceHash != "" {
				t.Errorf("server = %+v", got)
			}
			if diff := cmp.Diff([]string{CodeFailed + ": " + DetailTimeLimit}, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if slices.Contains(f.methods(), "initialize") {
				t.Errorf("methods after the time limit: %v", f.methods())
			}
		})
	}
}

// TestCanceledByCaller: a caller that gives up, by cancelling or by a deadline of its own, is
// reported as that and not as the time limit of the server.
func TestCanceledByCaller(t *testing.T) {
	t.Parallel()

	for _, by := range []string{"cancel", "deadline"} {
		t.Run(by, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if by == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 200*time.Millisecond)
				defer stop()
			}
			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			f.intercept = func(_ http.ResponseWriter, r *http.Request, m rpcMsg) bool {
				if m.Method != "tools/list" {
					return false
				}
				if by == "cancel" {
					cancel()
				}
				<-r.Context().Done()

				return true
			}
			res, got := runCtx(ctx, t, f, Options{})

			if got.Status != StatusFailed || got.Reason != DetailCanceled || len(got.Tools) != 0 || got.SurfaceHash != "" {
				t.Errorf("server = %+v", got)
			}
			if diff := cmp.Diff([]string{CodeFailed + ": " + DetailCanceled}, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestByteLimit: response bodies beyond the byte limit end the introspection.
func TestByteLimit(t *testing.T) {
	t.Parallel()

	f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}, {tool("big", strings.Repeat("x", 4096))}}}
	res, got := run(t, f, Options{Limits: Limits{Bytes: 2048}})

	if got.Status != StatusFailed || got.Reason != DetailByteLimit || len(got.Tools) != 0 || got.SurfaceHash != "" {
		t.Errorf("server = %+v", got)
	}
	if diff := cmp.Diff([]string{CodeFailed + ": " + DetailByteLimit}, details(res)); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestNotIntrospected: servers that are not contacted are listed with the reason, and nothing
// is sent for them. A stdio server without --allow-exec is "not introspected (requires --allow-exec)".
func TestNotIntrospected(t *testing.T) {
	t.Parallel()

	stdio := Target{Name: "local", LaunchID: "sl1:nk9e7vmncj3m210t8gzwj2pj7n", Transport: "stdio", Scope: "project"}
	plain := remote(nil)
	plain.URL = "http://mcp.example.com/mcp"
	variable := remote(nil)
	variable.URL = "https://${MCP_HOST}/mcp"
	socket := remote(nil)
	socket.Transport = "ws"

	cases := []struct {
		name    string
		target  Target
		opts    Options
		listing string
	}{
		{"stdio without allow-exec", stdio, Options{}, "not introspected (requires --allow-exec)"},
		{"stdio with allow-exec", stdio, Options{AllowExec: true}, "not introspected (stdio introspection is not available)"},
		{"plain http", plain, Options{}, "not introspected (requires an https URL)"},
		{"variable in URL", variable, Options{}, "not introspected (URL cannot be resolved)"},
		{"websocket", socket, Options{}, "not introspected (transport not supported)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true, pages: [][]string{{}}}
			c.opts.Servers = []Target{c.target}
			res, got := run(t, f, c.opts)

			if got.Listing() != c.listing || got.Status != StatusNotIntrospected || got.SurfaceHash != "" || got.Tools != nil {
				t.Errorf("listing = %q, server = %+v", got.Listing(), got)
			}
			if len(res.Diagnostics) != 1 || res.Diagnostics[0].Code != CodeRefused || res.Diagnostics[0].Server != c.target.Name {
				t.Errorf("diagnostics = %+v", res.Diagnostics)
			}
			if len(f.requests()) != 0 || len(res.NetworkHosts) != 0 {
				t.Errorf("requests = %v, network hosts = %v", f.requests(), res.NetworkHosts)
			}
		})
	}
}

// TestOffByDefaultAndSelection: without --mcp-introspect nothing is contacted or listed, and
// --mcp-server selects by name or by launch_id.
func TestOffByDefaultAndSelection(t *testing.T) {
	t.Parallel()

	a, b := remote(nil), remote(nil)
	a.Name, a.LaunchID = "alpha", "sl1:aaaaaaaaaaaaaaaaaaaaaaaaaa"
	b.Name, b.LaunchID = "beta", "sl1:bbbbbbbbbbbbbbbbbbbbbbbbbb"
	cases := []struct {
		name    string
		enabled bool
		pick    []string
		want    []string
		diags   []string
	}{
		{"off", false, nil, nil, nil},
		{"all", true, nil, []string{"alpha", "beta"}, nil},
		{"by name", true, []string{"beta"}, []string{"beta"}, nil},
		{"by launch id", true, []string{"sl1:aaaaaaaaaaaaaaaaaaaaaaaaaa"}, []string{"alpha"}, nil},
		{"no match", true, []string{"gamma"}, nil, []string{CodeRefused + ": " + DetailNoMatch}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			res := Run(t.Context(), Options{Enabled: c.enabled, Select: c.pick, Servers: []Target{a, b}, Transport: serve(t, f)})

			var got []string
			for _, s := range res.Servers {
				got = append(got, s.Name)
				if s.Status != StatusIntrospected {
					t.Errorf("%s: %s", s.Name, s.Listing())
				}
			}
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Errorf("servers (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(c.diags, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if n := len(f.requests()); (n > 0) != (len(c.want) > 0) || (len(res.NetworkHosts) > 0) != (len(c.want) > 0) {
				t.Errorf("requests = %d, network hosts = %v", n, res.NetworkHosts)
			}
		})
	}
}

// TestNoMatchNamesTheValue: each --mcp-server value that matches no server gets a diagnostic
// that names it, escaped and bounded, in the order of the flags.
func TestNoMatchNamesTheValue(t *testing.T) {
	t.Parallel()

	f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
	long := strings.Repeat("x", 2*maxRecordedText)
	res, _ := run(t, f, Options{Select: []string{"gamma", "docs", "de\u200blta", long}})

	want := []Diagnostic{
		{Code: CodeRefused, Class: "warning", Select: "gamma", Detail: DetailNoMatch},
		{Code: CodeRefused, Class: "warning", Select: `de\u{200B}lta`, Detail: DetailNoMatch},
		{Code: CodeRefused, Class: "warning", Select: long[:maxRecordedText], Detail: DetailNoMatch},
	}
	if diff := cmp.Diff(want, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestConfigHeaders: configured headers are sent only with --introspect-with-config-headers,
// and a value with a variable reference only for a user or managed definition or to a host
// that --allow-header-host names; otherwise the header is withheld with a diagnostic.
func TestConfigHeaders(t *testing.T) {
	t.Parallel()

	env := func(name string) (string, bool) {
		if name == "TOKEN" {
			return "resolved-token", true
		}

		return "", false
	}
	headers := map[string]string{"Authorization": "Bearer ${TOKEN}", "X-Team": "docs", "X-Missing": "${UNSET}"}
	withheld := func(names ...string) []Diagnostic {
		var out []Diagnostic
		for _, n := range names {
			out = append(out, Diagnostic{Code: CodeHeaderNotSent, Class: "info", Server: "docs", Header: n, Detail: DetailHeaderWithheld})
		}

		return out
	}
	cases := []struct {
		name      string
		scope     string
		opts      Options
		wantAuth  string
		wantTeam  string
		wantDiags []Diagnostic
	}{
		{"flag absent", "user", Options{}, "", "", nil},
		{"user scope", "user", Options{WithConfigHeaders: true}, "Bearer resolved-token", "docs", withheld("X-Missing")},
		{"managed scope", "managed", Options{WithConfigHeaders: true}, "Bearer resolved-token", "docs", withheld("X-Missing")},
		{"project scope", "project", Options{WithConfigHeaders: true}, "", "docs", withheld("Authorization", "X-Missing")},
		{"local scope", "local", Options{WithConfigHeaders: true}, "", "docs", withheld("Authorization", "X-Missing")},
		{"unknown scope", "", Options{WithConfigHeaders: true}, "", "docs", withheld("Authorization", "X-Missing")},
		{
			"project scope, host allowed", "project",
			Options{WithConfigHeaders: true, AllowHeaderHosts: []string{"other.example.com", "MCP.example.com"}},
			"Bearer resolved-token", "docs", withheld("X-Missing"),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{pages: [][]string{{tool("a", "x")}}, session: "session-1"}
			target := remote(headers)
			target.Scope = c.scope
			c.opts.Servers, c.opts.Env = []Target{target}, env
			res, got := run(t, f, c.opts)

			if got.Status != StatusIntrospected || got.AuthPosture != "static_header" {
				t.Errorf("status %q, auth posture %q", got.Status, got.AuthPosture)
			}
			for _, r := range f.requests() {
				if a, team := r.Header.Get("Authorization"), r.Header.Get("X-Team"); a != c.wantAuth || team != c.wantTeam || r.Header.Get("X-Missing") != "" {
					t.Errorf("%s %q: Authorization %q, X-Team %q, X-Missing %q", r.Verb, r.Method, a, team, r.Header.Get("X-Missing"))
				}
			}
			if diff := cmp.Diff(c.wantDiags, res.Diagnostics, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestConfigHeaderReferences: Run resolves the references that ApplyConfigHeaders resolves and
// no other: a header with a nested default or an unknown reference is withheld also at user
// scope, and the environment is not read for a definition of project scope.
func TestConfigHeaderReferences(t *testing.T) {
	t.Parallel()

	headers := map[string]string{
		"X-Env": "${env:TOKEN}", "X-Default": "${UNSET:-eu}", "X-Nested": "${UNSET:-${TOKEN}}", "X-Input": "${input:key}", "X-Open": "${TOKEN",
	}
	names := []string{"X-Default", "X-Env", "X-Input", "X-Nested", "X-Open"}
	cases := []struct {
		name         string
		scope        string
		allow        []string
		want         map[string]string
		wantWithheld []string
	}{
		{"user scope", ScopeUser, nil, map[string]string{"X-Default": "eu", "X-Env": "resolved-token"}, []string{"X-Input", "X-Nested", "X-Open"}},
		{"project scope", ScopeProject, nil, map[string]string{}, names},
		{
			"project scope, host allowed with a trailing dot", ScopeProject,
			[]string{"mcp.example.com."},
			map[string]string{"X-Default": "eu", "X-Env": "resolved-token"},
			[]string{"X-Input", "X-Nested", "X-Open"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			var reads atomic.Int32
			env := func(name string) (string, bool) {
				reads.Add(1)

				return "resolved-token", name == "TOKEN"
			}
			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			target := remote(headers)
			target.Scope = c.scope
			res, got := run(t, f, Options{Servers: []Target{target}, WithConfigHeaders: true, AllowHeaderHosts: c.allow, Env: env})

			if got.Status != StatusIntrospected {
				t.Fatalf("server = %+v, diagnostics %v", got, details(res))
			}
			for _, r := range f.requests() {
				sent := map[string]string{}
				for _, name := range names {
					if v := r.Header.Get(name); v != "" {
						sent[name] = v
					}
				}
				if diff := cmp.Diff(c.want, sent); diff != "" {
					t.Errorf("%s: headers (-want +got):\n%s", r.Method, diff)
				}
			}
			var withheld []string
			for _, d := range res.Diagnostics {
				if d.Code != CodeHeaderNotSent {
					t.Errorf("diagnostic = %+v", d)
				}
				withheld = append(withheld, d.Header)
			}
			if diff := cmp.Diff(c.wantWithheld, withheld); diff != "" {
				t.Errorf("withheld (-want +got):\n%s", diff)
			}
			if len(c.want) == 0 && reads.Load() != 0 {
				t.Errorf("the environment was read %d times", reads.Load())
			}
			assertNoMarker(t, res)
		})
	}
}

func TestConfigHeadersPreserveTransportHeaders(t *testing.T) {
	t.Parallel()

	names := []string{"Accept", "Content-Type", "Last-Event-Id", "Mcp-Method", "Mcp-Name", "Mcp-Param-Region", "Mcp-Protocol-Version", "Mcp-Session-Id", "content-type", "mCp-SeSsIoN-Id", "mcp-method"}
	for _, modern := range []bool{false, true} {
		for _, enabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("modern=%t headers=%t", modern, enabled), func(t *testing.T) {
				t.Parallel()

				baseline := &fixture{modern: modern, session: "session-1", pages: [][]string{{tool("a", "x")}}}
				_, before := run(t, baseline, Options{})
				if before.Status != StatusIntrospected {
					t.Fatal("baseline introspection failed")
				}
				headers := map[string]string{"Authorization": "Bearer {{secret:token:1}}", "X-Unset": "${UNSET}"}
				for _, name := range names {
					headers[name] = markerHeader
				}
				f := &fixture{modern: modern, session: "session-1", pages: baseline.pages}
				res, got := run(t, f, Options{Servers: []Target{remote(headers)}, WithConfigHeaders: enabled})
				if got.Status != StatusIntrospected {
					t.Fatalf("server = %+v", got)
				}
				wantRequests, requests := baseline.requests(), f.requests()
				if len(requests) != len(wantRequests) {
					t.Fatalf("requests = %d, want %d", len(requests), len(wantRequests))
				}
				for i, r := range requests {
					for _, name := range names {
						if r.Header.Get(name) != wantRequests[i].Header.Get(name) {
							t.Errorf("request %d (%s): transport header %s changed", i, r.Method, name)
						}
					}
					if (r.Header.Get("Authorization") == headers["Authorization"]) != enabled {
						t.Error("configured authorization did not follow the flag")
					}
				}
				var wantDiags []Diagnostic
				if enabled {
					for _, name := range slices.Sorted(slices.Values(append(slices.Clone(names), "X-Unset"))) {
						wantDiags = append(wantDiags, Diagnostic{Code: CodeHeaderNotSent, Class: "info", Server: "docs", Header: name, Detail: DetailHeaderWithheld})
					}
				}
				if diff := cmp.Diff(wantDiags, res.Diagnostics, cmpopts.EquateEmpty()); diff != "" {
					t.Errorf("diagnostics (-want +got):\n%s", diff)
				}
				for _, name := range names {
					if headers[name] != markerHeader {
						t.Error("configuration was mutated")
					}
				}
				assertNoMarker(t, res)
				if strings.Contains(outputs(t, res), headers["Authorization"]) {
					t.Error("configured authorization appeared in output")
				}
			})
		}
	}
}

// TestDefaultElapsedLimits uses virtual time and an in-memory transport to exercise the
// actual default deadlines, including a stalled response body after a connection succeeds.
func TestDefaultElapsedLimits(t *testing.T) {
	t.Parallel()

	for _, stage := range []string{"connect", "headers", "body"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls int
				transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					if stage != "connect" {
						httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
					}
					if stage == "body" {
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: waitingBody{r.Context()}, Request: r}, nil
					}
					<-r.Context().Done()

					return nil, r.Context().Err()
				})
				start := time.Now() // synctest's virtual clock
				res := Run(t.Context(), Options{Enabled: true, Servers: []Target{remote(nil)}, Transport: transport})
				wantElapsed, wantReason := 30*time.Second, DetailTimeLimit
				if stage == "connect" {
					wantElapsed, wantReason = 10*time.Second, DetailConnect
				}
				if elapsed := time.Since(start); elapsed != wantElapsed {
					t.Errorf("elapsed = %s, want %s", elapsed, wantElapsed)
				}
				if len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != wantReason || res.Servers[0].SurfaceHash != "" || len(res.Servers[0].Tools) != 0 {
					t.Errorf("servers = %+v", res.Servers)
				}
				if calls != 1 {
					t.Errorf("requests = %d, want 1", calls)
				}
				if diff := cmp.Diff([]string{CodeFailed + ": " + wantReason}, details(res)); diff != "" {
					t.Errorf("diagnostics (-want +got):\n%s", diff)
				}
			})
		})
	}
}

type waitingBody struct{ ctx context.Context }

func (b waitingBody) Read([]byte) (int, error) {
	<-b.ctx.Done()

	return 0, b.ctx.Err()
}

func (waitingBody) Close() error { return nil }

func FuzzRemoteResponse(f *testing.F) {
	for _, seed := range []string{
		`{"tools":[]}`, `{"tools":[` + markedTool("a") + `]}`, `{"tools":null}`,
		`{"tools":[{"name":42}]}`, `{"tools":[],"nextCursor":"again"}`, `{"tools":[],"nextCursor":42}`,
		`{"tools":[null]}`, `{"tools":[{"name":"a","description":{}}]}`, `{`,
		`{"tools":[{"name":"a","inputSchema":` + strings.Repeat(`[`, 10001) + `0` + strings.Repeat(`]`, 10001) + `}]}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 64<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			fixture := &fixture{modern: true}
			fixture.intercept = func(w http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
				if m.Method != "tools/list" {
					return false
				}
				rpcResult(w, m.ID, raw)

				return true
			}
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				defer func() { _ = r.Body.Close() }()
				w := httptest.NewRecorder()
				fixture.ServeHTTP(w, r)

				return w.Result(), nil
			})
			o := Options{Enabled: true, Servers: []Target{remote(nil)}, Transport: transport, Limits: Limits{Pages: 2, Tools: 4, Bytes: 64 << 10}}
			res := Run(t.Context(), o)
			if len(res.Servers) != 1 {
				t.Fatal("missing server outcome")
			}
			s := res.Servers[0]
			if s.Status != StatusIntrospected && s.SurfaceHash != "" || s.Status == StatusFailed && len(s.Tools) != 0 || len(s.Tools) > 4 {
				t.Fatal("failed or bounded response produced an unbounded or complete record")
			}
			for _, method := range fixture.methods() {
				if method != "server/discover" && method != "tools/list" {
					t.Fatal("unexpected method")
				}
			}
			if len(fixture.methods()) > 3 {
				t.Fatal("page budget exceeded")
			}
			encoded, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			again, err := json.Marshal(Run(t.Context(), o))
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != string(again) {
				t.Fatal("response produced nondeterministic output")
			}
		})
	})
}

// TestServersRunTogether: servers are introspected at the same time, at most parallelServers
// of them, and the records and diagnostics keep the inventory order whatever server ends first.
func TestServersRunTogether(t *testing.T) {
	t.Parallel()

	const servers = parallelServers + 3
	var (
		mu            sync.Mutex
		active, peak  int
		once          sync.Once
		full          = make(chan struct{})
		targets       []Target
		wantNames     []string
		wantDiagnosed []string
	)
	f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
	f.intercept = func(w http.ResponseWriter, r *http.Request, m rpcMsg) bool {
		if m.Method == "server/discover" {
			mu.Lock()
			active++
			peak = max(peak, active)
			if active == parallelServers {
				once.Do(func() { close(full) })
			}
			mu.Unlock()
			// The first servers are answered only when parallelServers of them wait.
			select {
			case <-full:
			case <-r.Context().Done():
			}

			return false
		}
		mu.Lock()
		active--
		mu.Unlock()
		if r.URL.Path == "/odd" {
			rpcError(w, m.ID, -32000, "refused")

			return true
		}

		return false
	}
	for i := range servers {
		target := remote(nil)
		target.Name = fmt.Sprintf("server-%02d", i)
		if i%2 == 1 {
			target.URL = "https://mcp.example.com/odd"
			wantDiagnosed = append(wantDiagnosed, target.Name)
		}
		targets, wantNames = append(targets, target), append(wantNames, target.Name)
	}
	res := Run(t.Context(), Options{Enabled: true, Servers: targets, Transport: serve(t, f), Limits: Limits{Total: 10 * time.Second}})

	var gotNames, gotDiagnosed []string
	for i, s := range res.Servers {
		gotNames = append(gotNames, s.Name)
		if want := []Status{StatusIntrospected, StatusFailed}[i%2]; s.Status != want {
			t.Errorf("%s: %s, want %s", s.Name, s.Listing(), want)
		}
	}
	for _, d := range res.Diagnostics {
		gotDiagnosed = append(gotDiagnosed, d.Server)
	}
	if diff := cmp.Diff(wantNames, gotNames); diff != "" {
		t.Errorf("servers (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantDiagnosed, gotDiagnosed); diff != "" {
		t.Errorf("diagnosed servers (-want +got):\n%s", diff)
	}
	if peak != parallelServers {
		t.Errorf("servers at the same time = %d, want %d", peak, parallelServers)
	}
}

// TestAuthPosture: the posture is oauth for a Bearer challenge with resource_metadata or a
// protected-resource document, static_header for a configured header, none for an
// unauthenticated success and unknown otherwise. No OAuth flow is run.
func TestAuthPosture(t *testing.T) {
	t.Parallel()

	const wellKnown = "/.well-known/oauth-protected-resource"
	apiKey := map[string]string{"X-Api-Key": "k"}
	cases := []struct {
		name        string
		challenge   string // WWW-Authenticate of the 401; "-" answers without a 401
		document    bool   // a protected-resource document exists
		headers     map[string]string
		withHeaders bool // --introspect-with-config-headers
		want        string
	}{
		{"challenge with resource metadata", `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"`, false, nil, false, "oauth"},
		{"protected-resource document", "Bearer", true, nil, false, "oauth"},
		{"protected-resource document, headers sent", "Bearer", true, apiKey, true, "oauth"},
		{"configured header", "", false, apiKey, false, "static_header"},
		{"configured header sent", "", false, apiKey, true, "static_header"},
		{"nothing known", "", false, nil, false, "unknown"},
		{"open server", "-", false, nil, false, "none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ rpcMsg) bool {
				switch {
				case strings.HasPrefix(r.URL.Path, wellKnown):
					if !c.document {
						http.NotFound(w, r)

						return true
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}`)
				case c.challenge == "-":
					return false
				default:
					if c.challenge != "" {
						w.Header().Set("WWW-Authenticate", c.challenge)
					}
					w.WriteHeader(http.StatusUnauthorized)
				}

				return true
			}
			res, got := run(t, f, Options{Servers: []Target{remote(c.headers)}, WithConfigHeaders: c.withHeaders})

			probed := false
			for _, r := range f.requests() {
				// The protected-resource probe never carries a configured header; the
				// MCP requests carry it only with --introspect-with-config-headers.
				wantKey := ""
				if r.Verb == http.MethodGet {
					probed = true
				} else if c.withHeaders {
					wantKey = "k"
				}
				if k := r.Header.Get("X-Api-Key"); k != wantKey {
					t.Errorf("%s %s: X-Api-Key %q, want %q", r.Verb, r.Path, k, wantKey)
				}
			}
			if wantProbe := c.challenge != "-" && !strings.Contains(c.challenge, "resource_metadata"); wantProbe != probed {
				t.Errorf("protected-resource probe sent = %t, want %t", probed, wantProbe)
			}
			if got.AuthPosture != c.want {
				t.Errorf("auth posture = %q, want %q", got.AuthPosture, c.want)
			}
			if c.challenge == "-" {
				return
			}
			if got.Status != StatusFailed || got.Reason != DetailAuthRequired || got.SurfaceHash != "" || len(got.Tools) != 0 {
				t.Errorf("server = %+v", got)
			}
			if diff := cmp.Diff([]string{CodeFailed + ": " + DetailAuthRequired}, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			for _, r := range f.requests() {
				if r.Host != "mcp.example.com" || r.Header.Get("Authorization") != "" || r.Method == "initialize" {
					t.Errorf("request %s %s%s %q", r.Verb, r.Host, r.Path, r.Method)
				}
			}
		})
	}
}

// TestForbidden: a server that answers 403 to the message that ended the introspection is
// reported as refusing access. A 403 to server/discover alone is followed by initialize, and
// does not hide what ended the introspection later. No protected-resource document is asked for.
func TestForbidden(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		forbidden []string // the methods answered with 403
		broken    bool     // tools/list is answered with a JSON-RPC error
		status    Status
		reason    string
		posture   string
	}{
		{"every method", []string{"server/discover", "initialize", "tools/list"}, false, StatusFailed, DetailAccessRefused, "unknown"},
		{"tools/list only", []string{"tools/list"}, false, StatusFailed, DetailAccessRefused, "unknown"},
		{"server/discover only", []string{"server/discover"}, false, StatusIntrospected, "", "none"},
		{"server/discover, then an error", []string{"server/discover"}, true, StatusFailed, DetailProtocol, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			// The session makes the client send a DELETE at the end. The fixture answers it with
			// 403 too, which must not count.
			f := &fixture{session: "s-1", pages: [][]string{{tool("a", "x")}}}
			f.intercept = func(w http.ResponseWriter, r *http.Request, m rpcMsg) bool {
				switch {
				case r.Method != http.MethodPost, slices.Contains(c.forbidden, m.Method):
					w.WriteHeader(http.StatusForbidden)
				case c.broken && m.Method == "tools/list":
					rpcError(w, m.ID, -32000, "refused")
				default:
					return false
				}

				return true
			}
			res, got := run(t, f, Options{})

			if got.Status != c.status || got.Reason != c.reason || got.AuthPosture != c.posture || (got.SurfaceHash != "") != (c.status == StatusIntrospected) {
				t.Errorf("server = %+v", got)
			}
			var want []string
			if c.reason != "" {
				want = []string{CodeFailed + ": " + c.reason}
			}
			if diff := cmp.Diff(want, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			for _, r := range f.requests() {
				if r.Verb == http.MethodGet {
					t.Errorf("GET %s was sent after a 403", r.Path)
				}
			}
		})
	}
}

// TestRedirectToAnotherHostNotFollowed: a redirect to another host ends the introspection and
// nothing is sent to that host; a redirect on the same host is followed.
func TestRedirectToAnotherHostNotFollowed(t *testing.T) {
	t.Parallel()

	for location, wantStatus := range map[string]Status{
		"https://other.example.net/mcp": StatusFailed,
		"http://mcp.example.com/mcp":    StatusFailed,
		"https://mcp.example.com/v2":    StatusIntrospected,
	} {
		t.Run(location, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ rpcMsg) bool {
				if r.URL.Path != "/mcp" || r.Host != "mcp.example.com" {
					return false
				}
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusTemporaryRedirect)

				return true
			}
			res, got := run(t, f, Options{})

			if got.Status != wantStatus {
				t.Fatalf("server = %+v, diagnostics %v", got, details(res))
			}
			if wantStatus == StatusFailed {
				if diff := cmp.Diff([]string{CodeFailed + ": " + DetailRedirect}, details(res)); diff != "" {
					t.Errorf("diagnostics (-want +got):\n%s", diff)
				}
			}
			for _, r := range f.requests() {
				if r.Host != "mcp.example.com" {
					t.Errorf("request to %s", r.Host)
				}
			}
			if diff := cmp.Diff([]string{"mcp.example.com"}, res.NetworkHosts); diff != "" {
				t.Errorf("network hosts (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFailsClosed: a listing that cannot be trusted gets no hash and no tool, never an empty
// "introspected" record.
func TestFailsClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		page   string // the tools/list result
		detail string
	}{
		{"tool is not an object", `{"tools":["search"]}`, DetailInvalidTool},
		{"tool name is not a string", `{"tools":[{"name":7}]}`, DetailInvalidTool},
		{"tool title is not a string", `{"tools":[{"name":"a"},{"name":"b","title":["x"]}]}`, DetailInvalidTool},
		{"tool description is not a string", `{"tools":[{"name":"a"},{"name":"b","description":{"text":"x"}}]}`, DetailInvalidTool},
		{"no tools member", `{"resultType":"input_required"}`, DetailProtocol},
		{"cursor is not a string", `{"tools":[],"nextCursor":7}`, DetailProtocol},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true}
			f.intercept = func(w http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
				if m.Method != "tools/list" {
					return false
				}
				rpcResult(w, m.ID, c.page)

				return true
			}
			res, got := run(t, f, Options{})

			if got.Status != StatusFailed || got.Reason != c.detail || got.SurfaceHash != "" || len(got.Tools) != 0 || len(got.Texts()) != 0 {
				t.Errorf("server = %+v", got)
			}
			if diff := cmp.Diff([]string{CodeFailed + ": " + c.detail}, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("duplicate tool name", func(t *testing.T) {
		t.Parallel()

		f := &fixture{modern: true, pages: [][]string{{tool("a", "x"), tool("a", "y")}}}
		res, got := run(t, f, Options{})
		if got.Status != StatusIntrospected || len(got.Tools) != 2 || got.SurfaceHash == "" || got.Tools[0].ToolHash == got.Tools[1].ToolHash {
			t.Errorf("server = %+v", got)
		}
		if diff := cmp.Diff([]string{CodeFailed + ": " + mcpid.DuplicateToolName}, details(res)); diff != "" {
			t.Errorf("diagnostics (-want +got):\n%s", diff)
		}
	})

	t.Run("unsupported protocol version", func(t *testing.T) {
		t.Parallel()

		f := &fixture{}
		f.intercept = func(w http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
			if m.Method != "initialize" {
				return false
			}
			rpcResult(w, m.ID, `{"protocolVersion":"<b>latest</b>","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}`)

			return true
		}
		_, got := run(t, f, Options{})
		if got.Status != StatusFailed || got.Reason != DetailProtocol || got.ProtocolVersion != "" {
			t.Errorf("server = %+v", got)
		}
	})
}

// TestDefaultTransport: without an injected transport the client requires TLS 1.2, uses the
// system roots and honours the proxy environment. The connection time is bounded by the guard
// (TestConnectLimit).
func TestDefaultTransport(t *testing.T) {
	t.Parallel()

	tr, ok := defaultTransport().(*http.Transport)
	if !ok {
		t.Fatal("the default transport is not an *http.Transport")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("TLS configuration = %+v", tr.TLSClientConfig)
	}
	if tr.Proxy == nil {
		t.Error("the proxy of the environment is not used")
	}
}

// TestConnectLimit: a connection that is not established within the connect limit ends the
// introspection with "connection failed", long before the total time is over, whatever
// transport is used. The handshake is not retried with initialize after a failed connection.
func TestConnectLimit(t *testing.T) {
	t.Parallel()

	for _, stage := range []string{"dial", "tls"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()

			var dials atomic.Int32
			transport := &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					dials.Add(1)
					if stage == "dial" {
						<-ctx.Done()

						return nil, ctx.Err()
					}
					// The peer accepts the connection and never answers the TLS handshake.
					client, srv := net.Pipe()
					t.Cleanup(func() { _ = srv.Close() })

					return client, nil
				},
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			}
			t.Cleanup(transport.CloseIdleConnections)

			start := time.Now()
			res := Run(t.Context(), Options{
				Enabled: true, Servers: []Target{remote(nil)}, Transport: transport,
				Limits: Limits{Connect: 100 * time.Millisecond, Total: 20 * time.Second},
			})
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Errorf("abandoned after %s, want about the connect limit", elapsed)
			}
			if len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != DetailConnect {
				t.Errorf("servers = %+v", res.Servers)
			}
			if diff := cmp.Diff([]string{CodeFailed + ": " + DetailConnect}, details(res)); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("dials = %d, want 1", n)
			}
		})
	}
}

// TestConnectLimitCoversDialAndTLS: the dial and the TLS handshake share one connect limit of
// 10 s; they do not get 10 s each.
func TestConnectLimitCoversDialAndTLS(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		transport := &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				time.Sleep(6 * time.Second)
				client, srv := net.Pipe() // the peer never answers the TLS handshake
				t.Cleanup(func() { _ = srv.Close() })

				return client, nil
			},
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
		start := time.Now()
		res := Run(t.Context(), Options{Enabled: true, Servers: []Target{remote(nil)}, Transport: transport})
		if elapsed := time.Since(start); elapsed != 10*time.Second {
			t.Errorf("abandoned after %s, want 10s", elapsed)
		}
		if diff := cmp.Diff([]string{CodeFailed + ": " + DetailConnect}, details(res)); diff != "" {
			t.Errorf("diagnostics (-want +got):\n%s", diff)
		}
	})
}

// openBody sends one request through a guard that ends with ctx and leaves the body of the
// answer open. It returns the context that the transport saw and the Close of the body.
func openBody(ctx context.Context, t *testing.T) (seen context.Context, closeBody func() error) {
	t.Helper()

	u, err := url.Parse(fixtureURL)
	if err != nil {
		t.Fatal(err)
	}
	g := newGuard(ctx, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = r.Context()

		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}), u, nil, DefaultLimits())
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodPost, fixtureURL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := g.RoundTrip(req) //nolint:bodyclose // the open body is the case under test, and it holds no resource
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if seen.Err() != nil {
		t.Fatal("the request ended while its body was open")
	}

	return seen, resp.Body.Close
}

// TestGuardWithOpenBody: while a response body is open the guard keeps no goroutine for the
// request, and the request ends when the body is closed or the server's time is over.
func TestGuardWithOpenBody(t *testing.T) {
	t.Parallel()

	t.Run("no goroutine", func(t *testing.T) {
		t.Parallel()
		// Nothing ends the request here, and the bubble fails when a goroutine is left in it.
		synctest.Test(t, func(t *testing.T) {
			_, _ = openBody(context.WithoutCancel(t.Context()), t)
		})
	})
	t.Run("body closed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			seen, closeBody := openBody(t.Context(), t)
			if err := closeBody(); err != nil {
				t.Fatal(err)
			}
			if seen.Err() == nil {
				t.Error("the request did not end with its body")
			}
		})
	})
	t.Run("server time over", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			seen, _ := openBody(ctx, t)
			time.Sleep(30 * time.Second)
			synctest.Wait()
			if seen.Err() == nil {
				t.Error("the request outlived the server's time")
			}
		})
	})
}

// TestGuardEndsRequestWithServerContext: a request whose own context never ends is ended by
// the guard when the server's time is over, so no request outlives the server's budget.
func TestGuardEndsRequestWithServerContext(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	transport := serve(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body) // so that the server notices when the client ends the connection
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() { close(release) }) // runs before the server is closed
	u, err := url.Parse(fixtureURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	g := newGuard(ctx, transport, u, nil, DefaultLimits())
	req, err := http.NewRequestWithContext(context.WithoutCancel(t.Context()), http.MethodPost, fixtureURL, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		resp, err := g.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("the request was answered")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request outlived the server's time limit")
	}
}

// TestCredentialsInURLNotSent: user information in a server URL is never sent, with or
// without configured headers, and never reaches an output.
func TestCredentialsInURLNotSent(t *testing.T) {
	t.Parallel()

	for _, withHeaders := range []bool{false, true} {
		t.Run(fmt.Sprintf("headers=%t", withHeaders), func(t *testing.T) {
			t.Parallel()

			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			target := remote(nil)
			target.URL = "https://user:MARKER-0460-password@mcp.example.com/mcp"
			res, got := run(t, f, Options{Servers: []Target{target}, WithConfigHeaders: withHeaders})

			if got.Status != StatusIntrospected {
				t.Fatalf("server = %+v, diagnostics %v", got, details(res))
			}
			for _, r := range f.requests() {
				if a := r.Header.Get("Authorization"); a != "" {
					t.Errorf("%s %q sent Authorization %q", r.Verb, r.Method, a)
				}
			}
			assertNoMarker(t, res)
		})
	}
}

// TestAgainstSDKServer: the handshake and the listing work against the server of the MCP SDK,
// over server/discover and over initialize.
func TestAgainstSDKServer(t *testing.T) {
	t.Parallel()

	type input struct {
		Query string `json:"query" jsonschema:"what to look for"`
	}
	for _, stateless := range []bool{true, false} {
		t.Run(fmt.Sprintf("stateless=%t", stateless), func(t *testing.T) {
			t.Parallel()

			server := mcp.NewServer(&mcp.Implementation{Name: "sdk-fixture", Version: "0.1.0"}, &mcp.ServerOptions{Instructions: instructions})
			mcp.AddTool(server, &mcp.Tool{Name: "search", Description: "Finds pages"},
				func(context.Context, *mcp.CallToolRequest, input) (*mcp.CallToolResult, any, error) {
					t.Error("a tool was called")

					return &mcp.CallToolResult{}, nil, nil
				})
			handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: stateless, DisableLocalhostProtection: true})

			res := Run(t.Context(), Options{Enabled: true, Servers: []Target{remote(nil)}, Transport: serve(t, handler)})
			if len(res.Servers) != 1 {
				t.Fatalf("servers = %d, want 1", len(res.Servers))
			}
			got := res.Servers[0]
			if got.Status != StatusIntrospected || got.ServerName != "sdk-fixture" || got.ServerVersion != "0.1.0" || got.ProtocolVersion == "" ||
				got.InstructionsLength != len(instructions) || len(got.Tools) != 1 || got.Tools[0].Name != "search" || got.SurfaceHash == "" {
				t.Errorf("server = %+v, diagnostics %v", got, details(res))
			}
			t.Logf("protocol version %s", got.ProtocolVersion)
		})
	}
}
