// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Limits bound the introspection of one remote server (scan-engine §8.6, rows "Calls" and
// "Limits"). A field that is not positive takes the value of DefaultLimits.
type Limits struct {
	Connect time.Duration // establishing a connection, TLS handshake included
	Total   time.Duration // everything sent to and received from one server
	Pages   int           // tools/list pages
	Tools   int           // tools kept from the listing
	Bytes   int64         // response bodies of one server, in total
}

// DefaultLimits returns the limits of scan-engine §8.6: connect 10 s, total 30 s, at most 50
// pages and 1,000 tools, response bodies of at most 8 MiB in total.
func DefaultLimits() Limits {
	return Limits{Connect: 10 * time.Second, Total: 30 * time.Second, Pages: 50, Tools: 1000, Bytes: 8 << 20}
}

// withDefaults returns l with every field that is not positive replaced by its default.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.Connect <= 0 {
		l.Connect = d.Connect
	}
	if l.Total <= 0 {
		l.Total = d.Total
	}
	if l.Pages <= 0 {
		l.Pages = d.Pages
	}
	if l.Tools <= 0 {
		l.Tools = d.Tools
	}
	if l.Bytes <= 0 {
		l.Bytes = d.Bytes
	}

	return l
}

// errTotalLimit is the cause of a server's context that ended at Limits.Total. A context that
// ended with another cause was ended by the caller of Run.
var errTotalLimit = errors.New("introspect: total time limit exceeded")

// defaultTransport returns the HTTPS transport of scan-engine §8.6: TLS 1.2 or later, the
// system roots and the proxy of the environment. The guard bounds the connection time, once
// for the dial, the proxy and the TLS handshake together.
func defaultTransport() http.RoundTripper {
	return &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
}

// isTransportHeader identifies headers controlled by the MCP HTTP transport, including
// session and resumption state and the headers that name the call and its parameters. Other
// connection headers are withheld by ApplyConfigHeaders.
func isTransportHeader(name string) bool {
	name = http.CanonicalHeaderKey(name)
	switch name {
	case "Accept", "Content-Type", "Last-Event-Id", "Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version", "Mcp-Session-Id":
		return true
	}

	return strings.HasPrefix(name, "Mcp-Param-")
}

// guard is the transport of one server. It lets a request through only to the server's own
// host over https (so a redirect to another host is not followed), ends every request with
// the server's context, ends a request that has no connection after the connect limit,
// counts response bodies against the byte limit, adds the configured headers that may be
// sent, and notes what the answers say about authentication.
type guard struct {
	base    http.RoundTripper
	ctx     context.Context // carries the time limit of the server; every request ends with it
	connect time.Duration   // the connect limit of every request
	host    string
	headers http.Header  // sent with every request except the unauthenticated GET probe
	version atomic.Value // string: Mcp-Protocol-Version after an initialize handshake

	left atomic.Int64 // bytes of response bodies still allowed

	contacted, answered, over, foreign, unauthorized, challenge atomic.Bool

	forbidden atomic.Bool // the last answer to a POST was a 403
}

func newGuard(ctx context.Context, base http.RoundTripper, u *url.URL, headers http.Header, lim Limits) *guard {
	g := &guard{base: base, ctx: ctx, connect: lim.Connect, host: u.Host, headers: headers}
	g.left.Store(lim.Bytes)

	return g
}

// onEnd calls f when the server's context ends, unless stop is called before.
func (g *guard) onEnd(f func()) (stop func() bool) { return context.AfterFunc(g.ctx, f) }

// RoundTrip implements http.RoundTripper.
func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, g.host) {
		g.foreign.Store(true)

		return nil, errors.New("introspect: request to another host refused")
	}
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	// The request ends with its own context or with the server's, whichever ends first, and
	// when it has no connection (dial, proxy and TLS handshake) after the connect limit. The
	// connect limit is a context deadline, like the total limit, so the package reads no clock
	// (structure test TestSingleClockAccess); connected ends it without cancelling the request.
	// For a transport that reports no connection to httptrace the connect limit lasts until
	// the response headers, which is stricter. release runs on an error here, or when the body
	// is closed. No goroutine waits for either context while the request is open.
	reqCtx, cancel := context.WithCancel(req.Context())
	unwatch := g.onEnd(cancel)
	connectCtx, connected := context.WithTimeout(reqCtx, g.connect)
	context.AfterFunc(connectCtx, func() {
		if errors.Is(connectCtx.Err(), context.DeadlineExceeded) { // not connected in time
			cancel()
		}
	})
	release := func() {
		unwatch()
		connected()
		cancel()
	}
	ctx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected() }})

	req = req.Clone(ctx)
	if req.Method != http.MethodGet {
		maps.Copy(req.Header, g.headers)
	}
	if v, _ := g.version.Load().(string); v != "" && req.Header.Get("Mcp-Protocol-Version") == "" {
		req.Header.Set("Mcp-Protocol-Version", v)
	}

	g.contacted.Store(true)
	resp, err := g.base.RoundTrip(req)
	connected()
	if err != nil {
		release()

		return nil, err
	}
	g.answered.Store(true)
	if req.Method == http.MethodPost {
		g.forbidden.Store(resp.StatusCode == http.StatusForbidden)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		g.unauthorized.Store(true)
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			v = strings.ToLower(v)
			if strings.HasPrefix(v, "bearer") && strings.Contains(v, "resource_metadata=") {
				g.challenge.Store(true)
			}
		}
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, g: g, done: release}

	return resp, nil
}

// limitedBody counts what is read against the byte limit of its guard.
type limitedBody struct {
	io.ReadCloser

	g    *guard
	done func()
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.g.left.Add(-int64(n)) < 0 {
		b.g.over.Store(true)

		return 0, errors.New("introspect: response size limit exceeded")
	}

	return n, err
}

func (b *limitedBody) Close() error {
	err := b.ReadCloser.Close()
	b.done()

	return err
}

// failure returns the detail of a failed introspection from what the guard saw.
func (g *guard) failure() string {
	switch {
	case g.over.Load():
		return DetailByteLimit
	case g.foreign.Load():
		return DetailRedirect
	case errors.Is(context.Cause(g.ctx), errTotalLimit):
		return DetailTimeLimit
	case g.ctx.Err() != nil:
		return DetailCanceled
	case g.unauthorized.Load():
		return DetailAuthRequired
	case g.forbidden.Load():
		return DetailAccessRefused
	case !g.answered.Load():
		return DetailConnect
	}

	return DetailProtocol
}
