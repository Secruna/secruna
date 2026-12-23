// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
)

const (
	connectionsArg  = "--update-connections"
	connectionsDone = "update connections checked"
)

// runUpdateConnections runs updateConnections in a child process, because net/http reads the proxy variables of
// the environment once per process.
func runUpdateConnections(t *testing.T, proxy string) {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestUpdateRefusesAnUnlistedRedirect$", "-test.v", "--", connectionsArg, proxy)
	tmp := t.TempDir()
	cmd.Env = []string{"TMPDIR=" + tmp, "TMP=" + tmp, "TEMP=" + tmp} // nothing inherited, so no proxy variable

	if proxy != "" {
		cmd.Env = append(cmd.Env, "HTTPS_PROXY=http://"+proxy)
	}

	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), connectionsDone) {
		t.Fatalf("child process: %v\n%s", err, out)
	}
}

// updateConnections runs the update on the default transport of net/http, with only its dial function and its
// root certificates replaced, and checks every address dialled: the feed hosts without a proxy; with one, the
// proxy alone, which is asked to connect to the feed hosts and to nothing else.
func updateConnections(t *testing.T, proxy string) {
	t.Helper()

	const (
		start   = "github.com:443"
		assets  = "release-assets.githubusercontent.com:443"
		objects = "objects.githubusercontent.com:443"
	)

	for _, tc := range []struct {
		name, last string // last is the target of the second redirect
		err        error
		targets    []string
	}{
		{"allowed", "https://objects.githubusercontent.com/b", nil, []string{start, assets, objects}},
		{"refused", "https://evil.example.com/b", feed.ErrRedirect, []string{start, assets}},
	} {
		newer := signedFeed(t, 4, "2026-11-24T10:00:00.000Z")
		o, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "github.com":
				http.Redirect(w, r, "https://release-assets.githubusercontent.com/a", http.StatusFound)
			case "release-assets.githubusercontent.com":
				http.Redirect(w, r, tc.last, http.StatusFound)
			default:
				_, _ = w.Write(newer)
			}
		})

		dialled, tunnelled, err := updateThrough(t, o, proxy)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.err)
		}

		wantDialled, wantTunnelled := tc.targets, []string(nil)
		if proxy != "" {
			wantDialled, wantTunnelled = slices.Repeat([]string{proxy}, len(tc.targets)), tc.targets
		}

		if diff := cmp.Diff(wantDialled, dialled); diff != "" {
			t.Errorf("%s: addresses dialled (-want +got):\n%s", tc.name, diff)
		}

		if diff := cmp.Diff(wantTunnelled, tunnelled); diff != "" {
			t.Errorf("%s: CONNECT targets (-want +got):\n%s", tc.name, diff)
		}
	}

	t.Log(connectionsDone)
}

// updateThrough runs Update without a transport of its own and returns the addresses that the default transport
// dialled and the targets that the in-memory proxy was asked for.
func updateThrough(t *testing.T, o feed.UpdateOptions, proxy string) (dialled, tunnelled []string, err error) {
	t.Helper()

	local, ok := o.Transport.(*http.Transport)
	if !ok {
		t.Fatal("serve returned no *http.Transport")
	}

	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("http.DefaultTransport is no *http.Transport")
	}

	var mu sync.Mutex

	record := func(list *[]string, addr string) {
		mu.Lock()
		defer mu.Unlock()

		*list = append(*list, addr)
	}

	replaced := def.Clone() // keeps the proxy function, which is under test
	replaced.TLSClientConfig = local.TLSClientConfig
	replaced.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		record(&dialled, addr)

		if addr != proxy {
			return local.DialContext(ctx, network, addr)
		}

		client, srv := net.Pipe()
		go connectProxy(srv, func(target string) (net.Conn, error) {
			record(&tunnelled, target)
			return local.DialContext(context.WithoutCancel(ctx), network, target)
		})

		return client, nil
	}

	http.DefaultTransport = replaced
	defer func() { http.DefaultTransport = def }()

	o.Transport = nil
	_, err = feed.Update(t.Context(), o)

	mu.Lock()
	defer mu.Unlock()

	return slices.Clone(dialled), slices.Clone(tunnelled), err
}

// connectProxy answers one CONNECT request on conn and copies bytes between conn and the dialled target.
func connectProxy(conn net.Conn, dial func(target string) (net.Conn, error)) {
	defer func() { _ = conn.Close() }()

	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil || req.Method != http.MethodConnect {
		return
	}

	target, err := dial(req.Host)
	if err != nil {
		return
	}

	defer func() { _ = target.Close() }()

	if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		return
	}

	go func() {
		_, _ = io.Copy(target, conn)
		_ = target.Close()
	}()

	_, _ = io.Copy(conn, target)
}
