// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// watchEgress counts, until the test ends, every attempt of this process to reach a host by name:
// each look-up through net.DefaultResolver (which every net.Dialer and http.Transport without a
// resolver of its own uses) and each request through http.DefaultTransport. Both are refused. The
// test must not run in parallel. The watch first proves that it sees a dial and a request to
// host, so that a count of zero afterwards means no attempt and not a watch that sees nothing.
func watchEgress(t *testing.T, host string) func() int64 {
	t.Helper()
	var count atomic.Int64
	resolver, transport := net.DefaultResolver, http.DefaultTransport
	t.Cleanup(func() { net.DefaultResolver, http.DefaultTransport = resolver, transport })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		count.Add(1)
		return nil, errors.New("egress refused")
	}}
	http.DefaultTransport = syncRoundTrip(func(*http.Request) (*http.Response, error) {
		count.Add(1)
		return nil, errors.New("egress refused")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, "443")); err == nil {
		_ = conn.Close()
		t.Fatal("the egress watch let a dial through")
	}
	dialed := count.Load()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the egress watch let a request through")
	}
	if dialed == 0 || count.Load() == dialed {
		t.Fatal("the egress watch is blind")
	}
	count.Store(0)
	return count.Load
}
