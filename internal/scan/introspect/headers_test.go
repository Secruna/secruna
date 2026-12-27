// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// token is the value of the variable TOKEN in the test environment. It is
// not a credential of any service.
const token = "not-a-real-token-0001"

// mcpJSON is a Claude Code MCP file with one remote server whose
// Authorization header refers to a variable of the user's environment. The
// same content is used as a project .mcp.json and as a user-scope file.
const mcpJSON = `{
  "mcpServers": {
    "tracker": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {"Authorization": "Bearer ${TOKEN}", "X-Client": "scan"}
    }
  }
}`

// received is one request as the fake server saw it.
type received struct {
	Host   string
	Header http.Header
}

// fakeMCP is a fake MCP server for every host name: an http.RoundTripper
// that answers initialize and records the host and the headers of each
// request. It opens no socket.
type fakeMCP struct {
	mu   sync.Mutex
	seen []received
}

func (f *fakeMCP) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.seen = append(f.seen, received{Host: req.URL.Hostname(), Header: req.Header.Clone()})
	f.mu.Unlock()

	const body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},` +
		`"serverInfo":{"name":"fake","version":"0"}}}`

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

// definition is one server of an MCP file with the scope of that file.
type definition struct {
	Server Server
	URL    string
}

// definitions reads the servers of an MCP file in name order.
func definitions(t *testing.T, doc, scope string) []definition {
	t.Helper()

	var file struct {
		Servers map[string]struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}

	if err := json.Unmarshal([]byte(doc), &file); err != nil {
		t.Fatalf("MCP file: %v", err)
	}

	out := make([]definition, 0, len(file.Servers))
	for name, s := range file.Servers {
		out = append(out, definition{Server{Name: name, Scope: scope, Headers: s.Headers}, s.URL})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Server.Name < out[j].Server.Name })

	return out
}

// environment returns a lookup over vars and the list of names it was asked for.
func environment(vars map[string]string) (func(string) (string, bool), *[]string) {
	asked := []string{}

	return func(name string) (string, bool) {
		asked = append(asked, name)
		v, ok := vars[name]

		return v, ok
	}, &asked
}

// initialize sends the initialize request of an introspection to the fake
// server, with the configuration headers that ApplyConfigHeaders lets through.
func initialize(t *testing.T, fake *fakeMCP, d definition, opts HeaderOptions) []HeaderDiagnostic {
	t.Helper()

	const body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, d.URL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")

	diags := ApplyConfigHeaders(req, d.Server, opts)

	resp, err := (&http.Client{Transport: fake}).Do(req)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}

	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize: status %d", resp.StatusCode)
	}

	return diags
}

// only returns the single request the fake server saw.
func only(t *testing.T, fake *fakeMCP) received {
	t.Helper()

	if len(fake.seen) != 1 {
		t.Fatalf("the fake server saw %d requests, want 1", len(fake.seen))
	}

	return fake.seen[0]
}

// TestProjectScopeReceivesNoResolvedHeader: a project .mcp.json with
// "Authorization: Bearer ${TOKEN}" and TOKEN set receives no Authorization
// header, the diagnostic names the server and the header, and the
// environment is not read for it.
func TestProjectScopeReceivesNoResolvedHeader(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{ScopeProject, ScopeLocal} {
		fake := &fakeMCP{}
		lookup, asked := environment(map[string]string{"TOKEN": token})
		d := definitions(t, mcpJSON, scope)[0]

		diags := initialize(t, fake, d, HeaderOptions{WithConfigHeaders: true, LookupEnv: lookup})

		got := only(t, fake)
		if v, ok := got.Header["Authorization"]; ok {
			t.Errorf("%s scope: the server received Authorization (%d values)", scope, len(v))
		}

		if got.Header.Get("X-Client") != "scan" {
			t.Errorf("%s scope: the literal header X-Client was not sent", scope)
		}

		want := []HeaderDiagnostic{{
			Code: CodeHeaderWithheld, Server: "tracker", Header: "Authorization", Reason: ReasonScope,
		}}
		if diff := cmp.Diff(want, diags); diff != "" {
			t.Errorf("%s scope: diagnostics (-want +got):\n%s", scope, diff)
		}

		if len(*asked) != 0 {
			t.Errorf("%s scope: the environment was read for %v", scope, *asked)
		}
	}

	if CodeHeaderWithheld != "introspection_header_withheld" {
		t.Errorf("diagnostic code = %q", CodeHeaderWithheld)
	}
}

// TestUserScopeReceivesResolvedHeader: the same definition in a user-scope
// or managed-scope file receives the resolved header.
func TestUserScopeReceivesResolvedHeader(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{ScopeUser, ScopeManaged} {
		fake := &fakeMCP{}
		lookup, _ := environment(map[string]string{"TOKEN": token})
		d := definitions(t, mcpJSON, scope)[0]

		diags := initialize(t, fake, d, HeaderOptions{WithConfigHeaders: true, LookupEnv: lookup})

		if got, want := only(t, fake).Header.Get("Authorization"), "Bearer "+token; got != want {
			t.Errorf("%s scope: Authorization was not the resolved value (length %d, want %d)",
				scope, len(got), len(want))
		}

		if len(diags) != 0 {
			t.Errorf("%s scope: diagnostics = %+v, want none", scope, diags)
		}
	}
}

// TestAllowHeaderHostNamesTheOnlyProjectHostThatReceives: with the host
// mcp.example.com allowed, the project-scope server at that host receives
// the header and a project-scope server at any other host does not.
func TestAllowHeaderHostNamesTheOnlyProjectHostThatReceives(t *testing.T) {
	t.Parallel()

	const doc = `{"mcpServers": {
	  "a-named":     {"url": "https://mcp.example.com/mcp",          "headers": {"Authorization": "Bearer ${TOKEN}"}},
	  "b-other":     {"url": "https://other.example.com/mcp",        "headers": {"Authorization": "Bearer ${TOKEN}"}},
	  "c-subdomain": {"url": "https://x.mcp.example.com/mcp",        "headers": {"Authorization": "Bearer ${TOKEN}"}},
	  "d-suffix":    {"url": "https://mcp.example.com.evil.test/",   "headers": {"Authorization": "Bearer ${TOKEN}"}},
	  "e-userinfo":  {"url": "https://mcp.example.com@evil.test/",   "headers": {"Authorization": "Bearer ${TOKEN}"}},
	  "f-case-port": {"url": "https://MCP.Example.COM:8443/mcp",     "headers": {"Authorization": "Bearer ${TOKEN}"}}
	}}`

	fake := &fakeMCP{}
	lookup, _ := environment(map[string]string{"TOKEN": token})
	opts := HeaderOptions{WithConfigHeaders: true, AllowHeaderHosts: []string{"mcp.example.com"}, LookupEnv: lookup}

	var withheld []string

	for _, d := range definitions(t, doc, ScopeProject) {
		for _, diag := range initialize(t, fake, d, opts) {
			withheld = append(withheld, diag.Server+" "+diag.Header+" "+diag.Reason)
		}
	}

	received := map[string]bool{}
	for _, r := range fake.seen {
		received[r.Host] = r.Header.Get("Authorization") == "Bearer "+token
	}

	wantReceived := map[string]bool{
		"mcp.example.com": true, "other.example.com": false, "x.mcp.example.com": false,
		"mcp.example.com.evil.test": false, "evil.test": false, "MCP.Example.COM": true,
	}
	if diff := cmp.Diff(wantReceived, received); diff != "" {
		t.Errorf("hosts that received the resolved header (-want +got):\n%s", diff)
	}

	wantWithheld := []string{
		"b-other Authorization scope", "c-subdomain Authorization scope",
		"d-suffix Authorization scope", "e-userinfo Authorization scope",
	}
	if diff := cmp.Diff(wantWithheld, withheld); diff != "" {
		t.Errorf("withheld (-want +got):\n%s", diff)
	}
}

// TestTokenAppearsInNoOutput: no diagnostic of any case carries the value
// of the variable, in any formatting, also when the value is resolved, when
// a header name is itself a reference and when resolution fails.
func TestTokenAppearsInNoOutput(t *testing.T) {
	t.Parallel()

	const doc = `{"mcpServers": {"tracker": {"url": "https://mcp.example.com/mcp", "headers": {
	  "Authorization": "Bearer ${TOKEN}", "X-Key": "${env:TOKEN}", "X-Default": "${TOKEN:-none}",
	  "X-Unset": "${MISSING}", "X-Input": "${input:key} ${TOKEN}", "${TOKEN}": "${TOKEN}"}}}}`

	var out strings.Builder

	for _, scope := range []string{ScopeProject, ScopeLocal, ScopeUser, ScopeManaged, "", "other"} {
		for _, with := range []bool{false, true} {
			fake := &fakeMCP{}
			lookup, _ := environment(map[string]string{"TOKEN": token})
			d := definitions(t, doc, scope)[0]

			diags := initialize(t, fake, d, HeaderOptions{WithConfigHeaders: with, LookupEnv: lookup})

			encoded, err := json.Marshal(diags)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			fmt.Fprintf(&out, "%v\n%+v\n%#v\n%s\n", diags, diags, diags, encoded)

			for name := range only(t, fake).Header {
				if strings.Contains(name, token) {
					t.Errorf("scope %q: a header name carries the value", scope)
				}
			}
		}
	}

	if strings.Contains(out.String(), token) {
		t.Error("a diagnostic carries the value of the variable")
	}

	if !strings.Contains(out.String(), CodeHeaderWithheld) {
		t.Error("no diagnostic was produced; the check above proved nothing")
	}
}

// TestHeaderDecisions pins each decision of ApplyConfigHeaders for one
// request to mcp.example.com.
func TestHeaderDecisions(t *testing.T) {
	t.Parallel()

	withheld := func(header, reason string) []HeaderDiagnostic {
		return []HeaderDiagnostic{{Code: CodeHeaderWithheld, Server: "s", Header: header, Reason: reason}}
	}

	tests := []struct {
		name      string
		scope     string
		headers   map[string]string
		opts      HeaderOptions
		noEnv     bool
		want      map[string]string
		wantDiags []HeaderDiagnostic
	}{
		{
			name: "without the switch nothing configured is sent and nothing is reported", scope: ScopeUser,
			headers: map[string]string{"Authorization": "Bearer ${TOKEN}", "X-Client": "scan"},
			want:    map[string]string{},
		},
		{
			name: "unknown scope is treated as project scope", scope: "workspace",
			headers: map[string]string{"X-Key": "${TOKEN}"}, opts: HeaderOptions{WithConfigHeaders: true},
			want: map[string]string{}, wantDiags: withheld("X-Key", ReasonScope),
		},
		{
			name: "absent scope is treated as project scope", scope: "",
			headers: map[string]string{"X-Key": "${TOKEN}"}, opts: HeaderOptions{WithConfigHeaders: true},
			want: map[string]string{}, wantDiags: withheld("X-Key", ReasonScope),
		},
		{
			name: "scope names are exact", scope: "User",
			headers: map[string]string{"X-Key": "${TOKEN}"}, opts: HeaderOptions{WithConfigHeaders: true},
			want: map[string]string{}, wantDiags: withheld("X-Key", ReasonScope),
		},
		{
			name: "every form Scan resolves", scope: ScopeUser,
			headers: map[string]string{"X-A": "${TOKEN}", "X-B": "k=${env:TOKEN};r=${REGION:-eu}", "X-C": "${UNSET:-d}"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-A": token, "X-B": "k=" + token + ";r=eu", "X-C": "d"},
		},
		{
			name: "an unset variable withholds the header", scope: ScopeUser,
			headers: map[string]string{"X-Key": "Bearer ${MISSING}", "X-Client": "scan"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-Client": "scan"}, wantDiags: withheld("X-Key", ReasonUnresolved),
		},
		{
			name: "a reference Scan cannot resolve withholds the header", scope: ScopeManaged,
			headers: map[string]string{"X-A": "${input:key}", "X-B": "${{ secrets.K }}", "X-C": "${TOKEN", "X-D": "${}"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{},
			wantDiags: []HeaderDiagnostic{
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-A", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-B", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-C", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-D", Reason: ReasonUnresolved},
			},
		},
		{
			name: "a nested reference in a default withholds the header", scope: ScopeUser,
			headers: map[string]string{
				"X-A": "${TOKEN:-${OTHER}}", "X-B": "${UNSET:-${TOKEN}}", "X-C": "${UNSET:-{x}}", "X-D": "${UNSET:-a$b}",
			},
			opts: HeaderOptions{WithConfigHeaders: true},
			want: map[string]string{},
			wantDiags: []HeaderDiagnostic{
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-A", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-B", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-C", Reason: ReasonUnresolved},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-D", Reason: ReasonUnresolved},
			},
		},
		{
			name: "no environment withholds the header", scope: ScopeUser, noEnv: true,
			headers: map[string]string{"X-Key": "${TOKEN}"}, opts: HeaderOptions{WithConfigHeaders: true},
			want: map[string]string{}, wantDiags: withheld("X-Key", ReasonUnresolved),
		},
		{
			name: "an allowed host entry is a bare host name", scope: ScopeProject,
			headers: map[string]string{"X-Key": "${TOKEN}"},
			opts: HeaderOptions{WithConfigHeaders: true, AllowHeaderHosts: []string{
				"", "*", "*.example.com", "example.com", "https://mcp.example.com", "mcp.example.com:443", "mcp.example.com/mcp",
			}},
			want: map[string]string{}, wantDiags: withheld("X-Key", ReasonScope),
		},
		{
			name: "an allowed host is compared without case and trailing dot", scope: ScopeLocal,
			headers: map[string]string{"X-Key": "${TOKEN}"},
			opts:    HeaderOptions{WithConfigHeaders: true, AllowHeaderHosts: []string{"MCP.example.com."}},
			want:    map[string]string{"X-Key": token},
		},
		{
			name: "a withheld header does not replace or keep a value of the same name", scope: ScopeProject,
			headers: map[string]string{"authorization": "Bearer ${TOKEN}", "X-Dollar": "cost $5"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-Dollar": "cost $5"}, wantDiags: withheld("authorization", ReasonScope),
		},
		{
			name: "of two names that differ only in case the later in byte order is sent", scope: ScopeUser,
			headers: map[string]string{"x-key": "lower ${TOKEN}", "X-KEY": "upper", "X-Key": "mixed"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-Key": "lower " + token},
		},
		{
			name: "a withheld name leaves the literal value of its other spelling", scope: ScopeProject,
			headers: map[string]string{"x-key": "${TOKEN}", "X-Key": "literal"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-Key": "literal"}, wantDiags: withheld("x-key", ReasonScope),
		},
		{
			name: "a name that is not a header name is withheld at every scope", scope: ScopeUser,
			headers: map[string]string{"": "a", "${TOKEN}": "${TOKEN}", "X Key": "b", "X-Key:": "c", "X-Schl\u00fcssel": "d", "X-Client": "scan"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-Client": "scan"},
			wantDiags: []HeaderDiagnostic{
				{Code: CodeHeaderWithheld, Server: "s", Header: "", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "${TOKEN}", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X Key", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-Key:", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-Schl\u00fcssel", Reason: ReasonInvalid},
			},
		},
		{
			name: "a written or resolved value with a control character is withheld", scope: ScopeUser,
			headers: map[string]string{"X-A": "a\r\nX-Injected: 1", "X-B": "Bearer ${LINES}", "X-C": "${UNSET:-a\x00}", "X-D": "a\tb"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-D": "a\tb"},
			wantDiags: []HeaderDiagnostic{
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-A", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-B", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "X-C", Reason: ReasonInvalid},
			},
		},
		{
			name: "a header that the HTTP client sets for the connection is withheld", scope: ScopeUser,
			headers: map[string]string{"host": "other.example.com", "Content-Length": "1", "transfer-encoding": "chunked", "Upgrade": "h2c"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{},
			wantDiags: []HeaderDiagnostic{
				{Code: CodeHeaderWithheld, Server: "s", Header: "Content-Length", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "Upgrade", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "host", Reason: ReasonInvalid},
				{Code: CodeHeaderWithheld, Server: "s", Header: "transfer-encoding", Reason: ReasonInvalid},
			},
		},
		{
			name: "a default is for a variable that is not set, not for an empty one", scope: ScopeUser,
			headers: map[string]string{"X-A": "a${EMPTY:-d}", "X-B": "b${UNSET:-d}", "X-C": "c${UNSET:-}", "X-D": "d${EMPTY}"},
			opts:    HeaderOptions{WithConfigHeaders: true},
			want:    map[string]string{"X-A": "a", "X-B": "bd", "X-C": "c", "X-D": "d"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeMCP{}
			opts := tc.opts

			if !tc.noEnv {
				opts.LookupEnv, _ = environment(map[string]string{"TOKEN": token, "EMPTY": "", "LINES": token + "\n"})
			}

			d := definition{Server{Name: "s", Scope: tc.scope, Headers: tc.headers}, "https://mcp.example.com/mcp"}
			diags := initialize(t, fake, d, opts)

			got := map[string]string{}

			for name, values := range only(t, fake).Header {
				if name != "Content-Type" {
					got[name] = strings.Join(values, "|")
				}
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("configuration headers received (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.wantDiags, diags); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestHeaderBytes compares the name and value checks with the HTTP client of
// the standard library for every byte: a header that the client refuses would
// fail the whole server, so it must be withheld, and no other header is.
func TestHeaderBytes(t *testing.T) {
	t.Parallel()

	fake := &fakeMCP{}
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errDialed
	}}

	for i := range 256 {
		text := "a" + string([]byte{byte(i)}) + "b"

		for name, value := range map[string]string{text: "v", "X-Key": text} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.example.com/mcp", http.NoBody)
			if err != nil {
				t.Fatalf("request: %v", err)
			}

			req.Header[name] = []string{value}

			resp, err := transport.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()

				t.Fatal("the transport answered without a connection")
			}

			accepted := errors.Is(err, errDialed)
			d := definition{Server{Name: "s", Scope: ScopeUser, Headers: map[string]string{name: value}}, "https://mcp.example.com/mcp"}
			diags := initialize(t, fake, d, HeaderOptions{WithConfigHeaders: true})

			if sent := len(diags) == 0; sent != accepted {
				t.Errorf("header %q: %q: sent = %t, the HTTP client accepts it = %t", name, value, sent, accepted)
			}
		}
	}
}

// errDialed is the answer of a transport that got as far as connecting.
var errDialed = errors.New("dialed")

// TestRunWithheldInvalidHeaders: a header that cannot be sent is left out
// and named, with its invisible characters escaped, and the server is still
// introspected; the value is in no output.
func TestRunWithheldInvalidHeaders(t *testing.T) {
	t.Parallel()

	f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
	lookup := func(string) (string, bool) { return token + "\n", true }
	res, got := run(t, f, Options{
		Servers: []Target{remote(map[string]string{
			"Authorization": "Bearer ${TOKEN}", "Host": "other.example.com", "X-Client": "scan", "X\u202e\x1b[31m": "v",
		})},
		WithConfigHeaders: true, Env: lookup,
	})

	if got.Status != StatusIntrospected {
		t.Fatalf("server = %+v, diagnostics %v", got, details(res))
	}

	for _, r := range f.requests() {
		if r.Host != "mcp.example.com" || r.Header.Get("X-Client") != "scan" || r.Header.Get("Authorization") != "" {
			t.Errorf("%s: host %q, headers of %d names", r.Method, r.Host, len(r.Header))
		}
	}

	var withheld []string
	for _, d := range res.Diagnostics {
		withheld = append(withheld, d.Code+" "+d.Header)
	}

	want := []string{
		CodeHeaderNotSent + " Authorization", CodeHeaderNotSent + " Host", CodeHeaderNotSent + ` X\u{202E}\u{1B}[31m`,
	}
	if diff := cmp.Diff(want, withheld); diff != "" {
		t.Errorf("withheld (-want +got):\n%s", diff)
	}

	if strings.Contains(fmt.Sprintf("%+v", res), token) {
		t.Error("the result carries the value of the variable")
	}
}

// TestRunSendsNoVariableInURL: a server URL with a variable reference is not
// contacted at any scope and the environment is not read for it, also when
// the user named its host.
func TestRunSendsNoVariableInURL(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{ScopeProject, ScopeLocal, ScopeUser, ScopeManaged} {
		for _, url := range []string{"https://mcp.example.com/${TOKEN}", "https://mcp.example.com/mcp?k=${TOKEN:-x}"} {
			f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
			lookup, asked := environment(map[string]string{"TOKEN": token})
			target := remote(map[string]string{"X-Key": "${TOKEN}"})
			target.Scope, target.URL = scope, url

			_, got := run(t, f, Options{
				Servers: []Target{target}, WithConfigHeaders: true, AllowHeaderHosts: []string{"mcp.example.com"}, Env: lookup,
			})

			if got.Status != StatusNotIntrospected || got.Reason != DetailBadURL {
				t.Errorf("%s scope, %s: %s", scope, url, got.Listing())
			}

			if len(f.requests()) != 0 || len(*asked) != 0 {
				t.Errorf("%s scope, %s: %d requests, environment read for %v", scope, url, len(f.requests()), *asked)
			}
		}
	}
}

// TestRunRedirectDoesNotCarryHeaders: a configured header that was sent to
// the server's host does not follow a redirect to another host, also when the
// user named that host as well.
func TestRunRedirectDoesNotCarryHeaders(t *testing.T) {
	t.Parallel()

	f := &fixture{modern: true, pages: [][]string{{tool("a", "x")}}}
	f.intercept = func(w http.ResponseWriter, r *http.Request, _ rpcMsg) bool {
		if r.Host != "mcp.example.com" {
			return false
		}

		w.Header().Set("Location", "https://other.example.net/mcp")
		w.WriteHeader(http.StatusTemporaryRedirect)

		return true
	}
	lookup, _ := environment(map[string]string{"TOKEN": token})
	_, got := run(t, f, Options{
		Servers:           []Target{remote(map[string]string{"X-Api-Key": "${TOKEN}"})},
		WithConfigHeaders: true, AllowHeaderHosts: []string{"other.example.net"}, Env: lookup,
	})

	if got.Status != StatusFailed || got.Reason != DetailRedirect {
		t.Errorf("server = %s", got.Listing())
	}

	carried := false

	for _, r := range f.requests() {
		if r.Host != "mcp.example.com" {
			t.Errorf("request to %s", r.Host)
		}

		carried = carried || r.Header.Get("X-Api-Key") == token
	}

	if !carried {
		t.Error("the header was not sent to the server's own host; the check above proved nothing")
	}
}

// TestAllowedHostForms pins which spellings of a host an entry of
// --allow-header-host names. Two spellings match only when a request to
// either goes to the same host; the HTTP client maps the dotted capital I to
// another name than "i".
func TestAllowedHostForms(t *testing.T) {
	t.Parallel()

	tests := []struct {
		entry, url string
		want       bool
	}{
		{"2001:db8::1", "https://[2001:db8::1]/mcp", true},
		{"[2001:db8::1]", "https://[2001:db8::1]:8443/mcp", true},
		{"2001:DB8:0:0:0:0:0:1", "https://[2001:db8::1]/mcp", true},
		{"[2001:db8::1]", "https://[2001:0DB8:0::0001]/mcp", true},
		{"[2001:db8::1]:443", "https://[2001:db8::1]/mcp", false},
		{"[2001:db8::1", "https://[2001:db8::1]/mcp", false},
		{"2001:db8::2", "https://[2001:db8::1]/mcp", false},
		{"fe80::1", "https://[fe80::1%25eth0]/mcp", false},
		{"fe80::1%eth0", "https://[fe80::1%25eth0]/mcp", true},
		{"192.0.2.7", "https://192.0.2.7/mcp", true},
		{"[192.0.2.7]", "https://192.0.2.7/mcp", false},
		{"192.0.2.7", "https://[::ffff:192.0.2.7]/mcp", false},
		{"mcp.example.com", "https://mcp.example.com./mcp", true},
		{"mcp.example.com", "https://mcp.example.com../mcp", false},
		{"bücher.example.com", "https://bücher.example.com/mcp", true},
		{"BüCHER.example.com", "https://bücher.EXAMPLE.com/mcp", true},
		{"BÜCHER.example.com", "https://bücher.example.com/mcp", false},
		{"xn--bcher-kva.example.com", "https://bücher.example.com/mcp", false},
		{"bücher.example.com", "https://xn--bcher-kva.example.com/mcp", false},
		{"mcpi.example.com", "https://mcp\u0130.example.com/mcp", false},
		{"mcpi.example.com", "https://mcp%C4%B0.example.com/mcp", false},
	}

	for _, tc := range tests {
		fake := &fakeMCP{}
		lookup, _ := environment(map[string]string{"TOKEN": token})
		d := definition{Server{Name: "s", Scope: ScopeProject, Headers: map[string]string{"X-Key": "${TOKEN}"}}, tc.url}

		initialize(t, fake, d, HeaderOptions{WithConfigHeaders: true, AllowHeaderHosts: []string{tc.entry}, LookupEnv: lookup})

		if got := only(t, fake).Header.Get("X-Key") == token; got != tc.want {
			t.Errorf("entry %q, URL %q: the header was sent = %t, want %t", tc.entry, tc.url, got, tc.want)
		}
	}
}

// reference is the grammar of the references that resolve accepts, written
// as one expression: the oracle of TestResolveEveryShortValue.
var reference = regexp.MustCompile(`\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(:-[^${}]*)?\}`)

// TestResolveEveryShortValue compares resolve with the oracle on every
// sequence of up to five pieces, shortest first, so that the first failure is
// also a smallest one: a value resolves exactly when nothing that opens a
// reference is left beside the references of the grammar and each of them
// has a value, and the text of a variable is never expanded again.
func TestResolveEveryShortValue(t *testing.T) {
	t.Parallel()

	pieces := []string{"${", "}", ":-", "env:", "SET", "UNSET", "$", "{", " "}
	vars := map[string]string{"SET": "${SET}"}
	lookup := func(name string) (string, bool) { v, ok := vars[name]; return v, ok }

	oracle := func(value string) (string, bool) {
		if !strings.Contains(value, "${") {
			return value, true
		}

		if strings.Contains(reference.ReplaceAllString(value, "\x00"), "${") {
			return "", false
		}

		ok := true
		out := reference.ReplaceAllStringFunc(value, func(ref string) string {
			m := reference.FindStringSubmatch(ref)
			if v, set := vars[m[1]]; set {
				return v
			}

			ok = ok && m[2] != ""

			return strings.TrimPrefix(m[2], ":-")
		})

		if !ok {
			return "", false
		}

		return out, true
	}

	resolved, refused := 0, 0
	values := []string{""}

	for range 5 {
		next := make([]string, 0, len(values)*len(pieces))

		for _, v := range values {
			for _, p := range pieces {
				next = append(next, v+p)
			}
		}

		values = next

		for _, value := range values {
			got, ok := resolve(value, lookup)

			want, wantOK := oracle(value)
			if got != want || ok != wantOK {
				t.Fatalf("resolve(%q) = %q, %t; want %q, %t", value, got, ok, want, wantOK)
			}

			if strings.Contains(value, "${") {
				if ok {
					resolved++
				} else {
					refused++
				}
			}
		}
	}

	if resolved < 100 || refused < 100 {
		t.Fatalf("%d values with a reference resolved and %d were refused; both must occur often", resolved, refused)
	}
}

// TestPropertyProjectScopeNeverSendsCredentialToUnnamedHost is the property
// over scopes and hosts: whatever the definition, the switch and the allowed
// hosts, a request carries the value of an environment variable only when
// the switch is on and the definition is at user or managed scope or the
// request's host was named by the user. Where it does not, the environment
// was not read, and no diagnostic carries the value.
func TestPropertyProjectScopeNeverSendsCredentialToUnnamedHost(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(17, 192)) //nolint:gosec // G404: deterministic test generator, not a secret

	pick := func(from []string) string { return from[r.IntN(len(from))] }
	scopes := []string{ScopeProject, ScopeLocal, ScopeUser, ScopeManaged, "", "Project", "USER", "managed ", "plugin"}
	hosts := []string{
		"mcp.example.com", "other.example.com", "x.mcp.example.com", "mcp.example.com.evil.test",
		"example.com", "evil.test", "localhost", "192.0.2.7",
	}
	urls := []string{"https://%s/mcp", "http://%s:8080/", "https://mcp.example.com@%s/", "https://%s./sse?h=mcp.example.com"}
	names := []string{"Authorization", "authorization", "X-Api-Key", "Cookie", "Proxy-Authorization", "X-Client"}
	values := []string{
		"Bearer ${TOKEN}", "${TOKEN}", "${env:TOKEN}", "${TOKEN:-fallback}", "a ${OTHER} b ${TOKEN}", "${MISSING}",
		"${input:key}", "literal", "cost $5", "${TOKEN", "$TOKEN", "%TOKEN%",
	}

	sent, held := 0, 0

	for i := range 5000 {
		host := pick(hosts)
		d := definition{
			Server{Name: "s", Scope: pick(scopes), Headers: map[string]string{}},
			fmt.Sprintf(pick(urls), host),
		}

		for range r.IntN(4) {
			d.Server.Headers[pick(names)] = pick(values)
		}

		var allowed []string
		for range r.IntN(3) {
			allowed = append(allowed, pick(hosts))
		}

		with := r.IntN(4) != 0
		named := false

		for _, a := range allowed {
			named = named || a == host
		}

		trusted := d.Server.Scope == ScopeUser || d.Server.Scope == ScopeManaged
		lookup, asked := environment(map[string]string{"TOKEN": token, "OTHER": "other-" + token})
		fake := &fakeMCP{}

		diags := initialize(t, fake, d, HeaderOptions{WithConfigHeaders: with, AllowHeaderHosts: allowed, LookupEnv: lookup})

		got := only(t, fake)
		if strings.TrimSuffix(got.Host, ".") != host {
			t.Fatalf("check %d: the request went to %q, the generator meant %q", i, got.Host, host)
		}

		carries := strings.Contains(fmt.Sprint(got.Header), token)
		if carries {
			sent++
		}

		if may := with && (trusted || named); !may {
			held++

			if carries || len(*asked) != 0 {
				t.Fatalf("check %d: scope %q, host %q, allowed %v, switch %t: value sent = %t, environment read for %v",
					i, d.Server.Scope, host, allowed, with, carries, *asked)
			}
		}

		if strings.Contains(fmt.Sprintf("%+v", diags), token) {
			t.Fatalf("check %d: a diagnostic carries the value", i)
		}
	}

	if sent < 100 || held < 100 {
		t.Fatalf("the generator sent the value %d times and withheld it %d times; both must occur often", sent, held)
	}
}
