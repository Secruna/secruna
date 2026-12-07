// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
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

// defaultTransport returns the HTTPS transport of scan-engine §8.6: TLS 1.2 or later, the
// system roots, the proxy of the environment, and the connection time bounded by lim.Connect.
func defaultTransport(lim Limits) http.RoundTripper {
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: lim.Connect}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: lim.Connect,
		ForceAttemptHTTP2:   true,
	}
}

// guard is the transport of one server. It lets a request through only to the server's own
// host over https (so a redirect to another host is not followed), ends every request with
// the server's context, counts response bodies against the byte limit, adds the configured
// headers that may be sent, and notes what the answers say about authentication.
type guard struct {
	base    http.RoundTripper
	ctx     context.Context // carries the time limit of the server; every request ends with it
	host    string
	headers map[string]string // sent with every request except the unauthenticated GET probe
	version atomic.Value      // string: Mcp-Protocol-Version after an initialize handshake

	left atomic.Int64 // bytes of response bodies still allowed

	contacted, answered, over, foreign, unauthorized, challenge atomic.Bool
}

func newGuard(ctx context.Context, base http.RoundTripper, u *url.URL, headers map[string]string, lim Limits) *guard {
	g := &guard{base: base, ctx: ctx, host: u.Host, headers: headers}
	g.left.Store(lim.Bytes)

	return g
}

// RoundTrip implements http.RoundTripper.
func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, g.host) {
		g.foreign.Store(true)

		return nil, errors.New("introspect: request to another host refused")
	}
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	// The request ends with its own context and with the server's, whichever ends first. The
	// goroutine returns when cancel is called: on an error here, or when the body is closed.
	ctx, cancel := context.WithCancel(req.Context())
	go func() {
		select {
		case <-g.ctx.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	req = req.Clone(ctx)
	if req.Method != http.MethodGet {
		for name, value := range g.headers {
			req.Header.Set(name, value)
		}
	}
	if v, _ := g.version.Load().(string); v != "" && req.Header.Get("Mcp-Protocol-Version") == "" {
		req.Header.Set("Mcp-Protocol-Version", v)
	}

	g.contacted.Store(true)
	resp, err := g.base.RoundTrip(req)
	if err != nil {
		cancel()

		return nil, err
	}
	g.answered.Store(true)
	if resp.StatusCode == http.StatusUnauthorized {
		g.unauthorized.Store(true)
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			v = strings.ToLower(v)
			if strings.HasPrefix(v, "bearer") && strings.Contains(v, "resource_metadata=") {
				g.challenge.Store(true)
			}
		}
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, g: g, done: cancel}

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
	case g.ctx.Err() != nil:
		return DetailTimeLimit
	case g.unauthorized.Load():
		return DetailAuthRequired
	case !g.answered.Load():
		return DetailConnect
	}

	return DetailProtocol
}
